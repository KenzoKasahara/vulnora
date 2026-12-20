package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// 外部 AI のプロバイダ（Issue #101。OpenAI と Anthropic）。
//
// SDK は入れず、標準の HTTP クライアントで書く（2026-11-13 に利用者と合意）。接続先はコードで固定し、
// 外部通信の許可リスト（要件定義書 9.7）に足した api.openai.com と api.anthropic.com だけにする。リダイレクトには進まない。
// ここにあるプロバイダは、external.go の経路（プレビュー、確認、送信）からだけ呼ぶ。応答の本文はログにも DB にも残さない。

// 外部のプロバイダの名前（保存用）。
const (
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"
)

// ExternalProviders は選べる外部のプロバイダ。
var ExternalProviders = []string{ProviderOpenAI, ProviderAnthropic}

// 接続先。コードで固定し、設定では変えられない。
const (
	openAIBaseURL    = "https://api.openai.com/v1"
	anthropicBaseURL = "https://api.anthropic.com/v1"
	// anthropicVersion は Anthropic の API の版（anthropic-version ヘッダー）。
	// 2026-12-05 に公式の文書（https://platform.claude.com/docs/en/api/versioning）で、最新の版であることを確かめた（Issue #367）。
	// 同じ文書のとおり、この版では temperature、top_p、top_k を送ると 400 になる。temperature を送らないことは
	// TestAnthropicProvider で確かめている。top_p と top_k は、要求の型（anthropicRequest）に項目が無いので送らない。
	anthropicVersion = "2026-10-21"
	// externalTimeout は外部 AI の1回の問い合わせの上限。
	externalTimeout = 3 * time.Minute
)

// NewExternalClient は外部 AI 用の HTTP クライアントを作る。リダイレクトには進まない。
func NewExternalClient() *http.Client {
	return &http.Client{
		Timeout: externalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// newExternalProvider は、名前 name のプロバイダを API キー apiKey で作る。知らない名前なら nil。
func newExternalProvider(name, apiKey string, client *http.Client) Provider {
	switch name {
	case ProviderOpenAI:
		return &OpenAI{APIKey: apiKey, BaseURL: openAIBaseURL, Client: client}
	case ProviderAnthropic:
		return &Anthropic{APIKey: apiKey, BaseURL: anthropicBaseURL, Client: client}
	}
	return nil
}

// externalSchema は、外部の API に渡す出力のスキーマ。数や長さの制約は外部の API が受け付けないことがあるので外す。
// 外した制約は parseOutput で確かめる。
func externalSchema(schema json.RawMessage) (json.RawMessage, error) {
	var v any
	if err := json.Unmarshal(schema, &v); err != nil {
		return nil, err
	}
	stripConstraints(v)
	return json.Marshal(v)
}

func stripConstraints(v any) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range []string{"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
			"minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems"} {
			delete(t, k)
		}
		for _, c := range t {
			stripConstraints(c)
		}
	case []any:
		for _, c := range t {
			stripConstraints(c)
		}
	}
}

// externalHTTPError は、外部の API のエラーの状態コードを、利用者に見せてよい理由にする。応答の本文は使わない
// （API キーの一部や、送った内容が含まれることがあるため）。
func externalHTTPError(name string, status int) error {
	var msg string
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		msg = "API キーが正しくないか、権限がありません"
	case status == http.StatusNotFound:
		msg = "モデルが見つかりません。モデル名を確認してください"
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		msg = "要求を受け付けませんでした。モデル名と、そのモデルが JSON スキーマの出力に対応しているかを確認してください"
	case status == http.StatusPaymentRequired || status == http.StatusTooManyRequests:
		msg = "呼び出しの上限（レート制限か、残高）に達しました。時間をおいてやり直してください"
	case status >= 500:
		msg = "混み合っているか、障害が起きています。時間をおいてやり直してください"
	default:
		msg = "エラーが返りました"
	}
	return &ProviderError{Msg: fmt.Sprintf("%s: %s（HTTP %d）", name, msg, status)}
}

func externalDo(ctx context.Context, client *http.Client, name, url string, body []byte, header http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, &ProviderError{Msg: "接続先の URL が不正です"}
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil && !isDeadline(ctx, err) {
			return nil, ctx.Err()
		}
		if isDeadline(ctx, err) {
			return nil, &ProviderError{Msg: name + ": 応答が時間内に返りませんでした"}
		}
		return nil, &ProviderError{Msg: name + ": 接続できません（ネットワークを確認してください）"}
	}
	defer resp.Body.Close()
	data, err := readLimited(resp)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, externalHTTPError(name, resp.StatusCode)
	}
	return data, nil
}

func isDeadline(ctx context.Context, err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

func readLimited(resp *http.Response) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, &ProviderError{Msg: "AI の応答を受信できませんでした"}
	}
	if len(data) > maxResponseBytes {
		return nil, &ProviderError{Msg: "AI の応答が大きすぎます"}
	}
	return data, nil
}

// --- OpenAI ---

// OpenAI は OpenAI の Chat Completions API に接続する。
type OpenAI struct {
	APIKey  string
	BaseURL string
	Client  *http.Client
}

// Name は保存用の名前を返す。
func (p *OpenAI) Name() string { return ProviderOpenAI }

type openAIRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	// MaxCompletionTokens は出力の上限。新しいモデルは max_tokens を受け付けない。考える過程も含む。
	MaxCompletionTokens int             `json:"max_completion_tokens,omitempty"`
	ResponseFormat      *responseFormat `json:"response_format,omitempty"`
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
			Refusal string `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Complete は Chat Completions API を呼ぶ。temperature は送らない（受け付けないモデルがあるため）。
func (p *OpenAI) Complete(ctx context.Context, req Request) (Response, error) {
	body := openAIRequest{
		Model:               req.Model,
		Messages:            []chatMessage{{Role: "system", Content: req.System}, {Role: "user", Content: req.User}},
		MaxCompletionTokens: req.MaxTokens,
	}
	if len(req.Schema) > 0 {
		s, err := externalSchema(req.Schema)
		if err != nil {
			return Response{}, err
		}
		body.ResponseFormat = &responseFormat{Type: "json_schema", JSONSchema: &jsonSchema{Name: req.SchemaName, Strict: true, Schema: s}}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Response{}, err
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+p.APIKey)
	data, err := externalDo(ctx, p.Client, "OpenAI", strings.TrimRight(p.BaseURL, "/")+"/chat/completions", b, h)
	if err != nil {
		return Response{}, err
	}
	var r openAIResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Response{}, &ProviderError{Msg: "OpenAI: 応答を読めません"}
	}
	res := Response{InputTokens: r.Usage.PromptTokens, OutputTokens: r.Usage.CompletionTokens}
	switch {
	case len(r.Choices) == 0:
		return res, &ProviderError{Msg: "OpenAI: 応答が空です"}
	case r.Choices[0].Message.Refusal != "":
		return res, &ProviderError{Msg: "OpenAI: AI が回答を断りました"}
	case r.Choices[0].FinishReason == "length":
		return res, &ProviderError{Msg: "OpenAI: 出力が最大トークン数で途中で切れました。1回あたりの最大トークン数を上げてください"}
	}
	res.Text = r.Choices[0].Message.Content
	return res, nil
}

// Models は使わない（外部への通信を、送信の経路のほかに増やさないため）。
func (p *OpenAI) Models(context.Context) ([]string, error) {
	return nil, &ProviderError{Msg: "外部 AI のモデルの一覧は取得しません。モデル名を入力してください"}
}

// --- Anthropic ---

// Anthropic は Anthropic の Messages API に接続する。
type Anthropic struct {
	APIKey  string
	BaseURL string
	Client  *http.Client
}

// Name は保存用の名前を返す。
func (p *Anthropic) Name() string { return ProviderAnthropic }

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicFormat struct {
	Type   string          `json:"type"`
	Schema json.RawMessage `json:"schema"`
}

type anthropicOutputConfig struct {
	Format *anthropicFormat `json:"format,omitempty"`
	// Effort は考える量。上限（Issue #7）の中で答えまで届くように low にする。
	Effort string `json:"effort,omitempty"`
}

type anthropicRequest struct {
	Model        string                 `json:"model"`
	MaxTokens    int                    `json:"max_tokens"`
	System       string                 `json:"system,omitempty"`
	Messages     []anthropicMessage     `json:"messages"`
	OutputConfig *anthropicOutputConfig `json:"output_config,omitempty"`
}

type anthropicResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// anthropicEffort は Anthropic に送る考える量。出力の上限に考える過程も含まれるため、少なめにする。
const anthropicEffort = "low"

// Complete は Messages API を呼ぶ。システム指示と解析対象のデータは、system と user に分けて渡す。
func (p *Anthropic) Complete(ctx context.Context, req Request) (Response, error) {
	body := anthropicRequest{
		Model:        req.Model,
		MaxTokens:    req.MaxTokens,
		System:       req.System,
		Messages:     []anthropicMessage{{Role: "user", Content: req.User}},
		OutputConfig: &anthropicOutputConfig{Effort: anthropicEffort},
	}
	if len(req.Schema) > 0 {
		s, err := externalSchema(req.Schema)
		if err != nil {
			return Response{}, err
		}
		body.OutputConfig.Format = &anthropicFormat{Type: "json_schema", Schema: s}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Response{}, err
	}
	h := http.Header{}
	h.Set("x-api-key", p.APIKey)
	h.Set("anthropic-version", anthropicVersion)
	data, err := externalDo(ctx, p.Client, "Anthropic", strings.TrimRight(p.BaseURL, "/")+"/messages", b, h)
	if err != nil {
		return Response{}, err
	}
	var r anthropicResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Response{}, &ProviderError{Msg: "Anthropic: 応答を読めません"}
	}
	res := Response{InputTokens: r.Usage.InputTokens, OutputTokens: r.Usage.OutputTokens}
	switch r.StopReason {
	case "max_tokens":
		return res, &ProviderError{Msg: "Anthropic: 出力が最大トークン数で途中で切れました。1回あたりの最大トークン数を上げてください"}
	case "refusal":
		return res, &ProviderError{Msg: "Anthropic: AI が回答を断りました"}
	}
	var text strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" { // 考える過程（thinking）は使わない
			text.WriteString(c.Text)
		}
	}
	if text.Len() == 0 {
		return res, &ProviderError{Msg: "Anthropic: 応答が空です"}
	}
	res.Text = text.String()
	return res, nil
}

// Models は使わない（外部への通信を、送信の経路のほかに増やさないため）。
func (p *Anthropic) Models(context.Context) ([]string, error) {
	return nil, &ProviderError{Msg: "外部 AI のモデルの一覧は取得しません。モデル名を入力してください"}
}
