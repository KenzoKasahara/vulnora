// Package ai は検出結果の AI 解析を行う。
//
// プロバイダごとの違いは Provider の裏に隠し、ほかの AI に差し替えられるようにする（要件定義書 v3「AIプロバイダ・モデル」）。
// ローカル LLM（OpenAI 互換 API。Ollama、llama.cpp server、LM Studio）はここに、外部 API（OpenAI、Anthropic。Issue #101）は
// external_providers.go にある。外部 API は、送信レベルの判定、マスク、プレビューと確認、送信ログの記録をまとめた
// external.go の経路（Issue #6）からだけ呼ぶ。それを通らずに外部 API を呼ぶコードを書かない。Amazon Bedrock は保留（Issue #102）。
package ai

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Request は1回の問い合わせ。System はシステム指示、User は解析対象のデータで、混ぜずに別のメッセージで渡す。
type Request struct {
	Model     string
	System    string
	User      string
	MaxTokens int
	// Schema は出力の JSON スキーマ。対応するプロバイダでは出力をこの形に制約する。
	Schema     json.RawMessage
	SchemaName string
	// Images は User と一緒に渡す画像（PNG）。構成図の画像の読み取り（Issue #70）で使う。
	Images [][]byte
	// NoThinking は、考える過程（thinking）を持つモデルで、それを切る。
	// 切らないと遅いうえに、出力の上限を考える過程で使い切って答えが空になるモデルがある（Issue #70 の測定）。
	NoThinking bool
}

// Response は問い合わせの結果。
type Response struct {
	Text         string
	InputTokens  int
	OutputTokens int
}

// Provider は LLM の接続先。
type Provider interface {
	// Name は保存用の名前（local など）。
	Name() string
	Complete(ctx context.Context, req Request) (Response, error)
	Models(ctx context.Context) ([]string, error)
}

// ProviderError は利用者に見せてよい失敗の理由を持つ。応答の本文はログにも出さない。
type ProviderError struct{ Msg string }

func (e *ProviderError) Error() string { return e.Msg }

// 応答の本文の上限。
const maxResponseBytes = 1 << 20

// OpenAICompat は OpenAI 互換の Chat Completions API に接続する。
type OpenAICompat struct {
	ProviderName string
	BaseURL      string // 例: http://127.0.0.1:11434/v1
	Client       *http.Client
}

// Name は保存用の名前を返す。
func (p *OpenAICompat) Name() string { return p.ProviderName }

type chatMessage struct {
	Role string `json:"role"`
	// Content は文字列か、文字と画像を並べた []contentPart。
	Content any `json:"content"`
}

type contentPart struct {
	Type     string    `json:"type"`
	Text     string    `json:"text,omitempty"`
	ImageURL *imageURL `json:"image_url,omitempty"`
}

type imageURL struct {
	URL string `json:"url"`
}

type chatRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	Temperature    float64         `json:"temperature"`
	MaxTokens      int             `json:"max_tokens,omitempty"`
	Stream         bool            `json:"stream"`
	ResponseFormat *responseFormat `json:"response_format,omitempty"`
	// ReasoningEffort は考える過程の量。"none" で切る（Ollama の OpenAI 互換 API）。対応しない接続先は無視する。
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

type responseFormat struct {
	Type       string      `json:"type"`
	JSONSchema *jsonSchema `json:"json_schema,omitempty"`
}

type jsonSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Complete は Chat Completions API を呼ぶ。
func (p *OpenAICompat) Complete(ctx context.Context, req Request) (Response, error) {
	var user any = req.User
	if len(req.Images) > 0 {
		parts := []contentPart{{Type: "text", Text: req.User}}
		for _, img := range req.Images {
			parts = append(parts, contentPart{Type: "image_url", ImageURL: &imageURL{URL: "data:image/png;base64," + base64.StdEncoding.EncodeToString(img)}})
		}
		user = parts
	}
	body := chatRequest{
		Model:       req.Model,
		Messages:    []chatMessage{{Role: "system", Content: req.System}, {Role: "user", Content: user}},
		Temperature: 0,
		MaxTokens:   req.MaxTokens,
	}
	if req.NoThinking {
		body.ReasoningEffort = "none"
	}
	if len(req.Schema) > 0 {
		body.ResponseFormat = &responseFormat{Type: "json_schema", JSONSchema: &jsonSchema{Name: req.SchemaName, Strict: true, Schema: req.Schema}}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Response{}, err
	}
	data, err := p.do(ctx, http.MethodPost, "/chat/completions", b)
	if err != nil {
		return Response{}, err
	}
	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return Response{}, &ProviderError{Msg: "AI の応答を読めません"}
	}
	res := Response{InputTokens: cr.Usage.PromptTokens, OutputTokens: cr.Usage.CompletionTokens}
	if len(cr.Choices) == 0 {
		return res, &ProviderError{Msg: "AI の応答が空です"}
	}
	if cr.Choices[0].FinishReason == "length" {
		return res, &ProviderError{Msg: "AI の出力が最大トークン数で途中で切れました"}
	}
	res.Text = cr.Choices[0].Message.Content
	return res, nil
}

// Models は接続先で使えるモデルの一覧を返す。
func (p *OpenAICompat) Models(ctx context.Context) ([]string, error) {
	data, err := p.do(ctx, http.MethodGet, "/models", nil)
	if err != nil {
		return nil, err
	}
	var mr struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &mr); err != nil {
		return nil, &ProviderError{Msg: "モデルの一覧を読めません"}
	}
	out := make([]string, 0, len(mr.Data))
	for _, m := range mr.Data {
		out = append(out, m.ID)
	}
	return out, nil
}

func (p *OpenAICompat) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	status, data, err := roundTrip(ctx, p.Client, method, strings.TrimRight(p.BaseURL, "/")+path, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		msg := fmt.Sprintf("AI がエラーを返しました（HTTP %d）", status)
		if status == http.StatusNotFound {
			msg += "。モデル名か URL が正しいか確認してください"
		}
		return nil, &ProviderError{Msg: msg}
	}
	return data, nil
}

// connectError は接続の失敗を、利用者に見せてよい理由にする。
func connectError(ctx context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &ProviderError{Msg: "AI の応答が時間内に返りませんでした"}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errDisallowedAddr) {
		return &ProviderError{Msg: "接続先のアドレスが許可されていません"}
	}
	return &ProviderError{Msg: "AI に接続できません（ローカル LLM が起動しているか確認してください）"}
}

// localTimeout はローカル LLM の1回の問い合わせの上限。CPU だけで動かすと数分かかることがある。
const localTimeout = 5 * time.Minute
