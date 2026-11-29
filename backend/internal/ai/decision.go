package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// 判定用のモデル（nimble など）への問い合わせ（Issue #38）。
// 判定用のモデルは文章を生成せず、決められた選択肢の中から選んで、選択肢ごとの確率を返す。
// Chat Completions では呼べないため、Ollama の判定用の API（POST /v1/systemone）を使う。

// QuestionChoice は選択肢から1つ選ばせる質問の種類。
const QuestionChoice = "choice"

// Question は判定用のモデルへの質問1つ。Criteria は選択肢の名前と、その説明（無ければ nil）。
type Question struct {
	Type         string             `json:"type"`
	Instructions string             `json:"instructions"`
	Criteria     map[string]*string `json:"criteria"`
}

// DecisionRequest は1回の判定。State は判定対象のデータで、質問（指示）とは別の項目で渡す。
type DecisionRequest struct {
	Model     string              `json:"model"`
	State     any                 `json:"state"`
	Questions map[string]Question `json:"questions"`
}

// Answer は質問1つへの答え。Confidence は 0〜1 で、選択肢への確率の偏りを表す（正解率ではない）。
type Answer struct {
	Choice     string
	Confidence float64
}

// DecisionResponse は判定の結果。Answers は、質問の名前ごとの検証済みの答え。
type DecisionResponse struct {
	Answers     map[string]Answer
	InputTokens int
}

// Decider は判定用のモデルの接続先。
type Decider interface {
	Decide(ctx context.Context, req DecisionRequest) (DecisionResponse, error)
}

// SystemOne は Ollama の判定用の API に接続する。
type SystemOne struct {
	BaseURL string // 例: http://127.0.0.1:11434/v1
	Client  *http.Client
}

type systemOneResponse struct {
	Answers map[string]struct {
		Type       string   `json:"type"`
		Choice     string   `json:"choice"`
		Confidence *float64 `json:"confidence"`
	} `json:"answers"`
	Usage struct {
		InputTokens int `json:"input_tokens"`
	} `json:"usage"`
}

// Decide は判定用の API を呼び、答えを質問の選択肢と突き合わせて検証する。
// 質問に答えが無い、選択肢に無い答え、範囲外の確信度は、出力が不正として扱う。応答の本文はログにも出さない。
func (p *SystemOne) Decide(ctx context.Context, req DecisionRequest) (DecisionResponse, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return DecisionResponse{}, err
	}
	status, data, err := roundTrip(ctx, p.Client, http.MethodPost, strings.TrimRight(p.BaseURL, "/")+"/systemone", b)
	if err != nil {
		return DecisionResponse{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest:
		if msg, ok := contextExceededMessage(data); ok {
			return DecisionResponse{}, &ProviderError{Msg: msg}
		}
		return DecisionResponse{}, &ProviderError{Msg: "判定用のモデルが入力を受け付けませんでした。設定したモデルが判定用（nimble など）か、構成図が大きすぎないかを確認してください"}
	case http.StatusNotFound:
		return DecisionResponse{}, &ProviderError{Msg: "判定用のモデルが見つかりません。`ollama pull` で取得し、設定のモデル名と URL を確認してください"}
	case http.StatusRequestEntityTooLarge:
		return DecisionResponse{}, &ProviderError{Msg: "判定用のモデルへの入力が大きすぎます（構成図が大きい可能性があります）"}
	default:
		return DecisionResponse{}, &ProviderError{Msg: fmt.Sprintf("判定用のモデルがエラーを返しました（HTTP %d）", status)}
	}
	var sr systemOneResponse
	if err := json.Unmarshal(data, &sr); err != nil {
		return DecisionResponse{}, errInvalidDecision
	}
	res := DecisionResponse{Answers: map[string]Answer{}, InputTokens: sr.Usage.InputTokens}
	for name, q := range req.Questions {
		a, ok := sr.Answers[name]
		if !ok || a.Type != q.Type || a.Confidence == nil {
			return res, errInvalidDecision
		}
		if _, ok := q.Criteria[a.Choice]; !ok {
			return res, errInvalidDecision
		}
		c := *a.Confidence
		if math.IsNaN(c) || c < 0 || c > 1 {
			return res, errInvalidDecision
		}
		res.Answers[name] = Answer{Choice: a.Choice, Confidence: c}
	}
	return res, nil
}

// contextExceededPattern は、入力が文脈の長さを超えたときの Ollama のエラー（Issue #65）。
// 例: {"error":"request (10497 tokens) exceeds the available context size (8448 tokens), try increasing it"}
// 判定の API は、解析の API（Chat Completions）と違って、超えた入力を黙って切り捨てずにこのエラーを返す。
var contextExceededPattern = regexp.MustCompile(`request \((\d+) tokens\) exceeds the available context size \((\d+) tokens\)`)

// contextExceededMessage は、応答の本文が文脈の長さを超えたというエラーなら、利用者向けの案内を返す。
// 応答の本文はそのまま見せず、トークン数だけを取り出す。
func contextExceededMessage(body []byte) (string, bool) {
	m := contextExceededPattern.FindSubmatch(body)
	if m == nil {
		return "", false
	}
	req, err1 := strconv.Atoi(string(m[1]))
	limit, err2 := strconv.Atoi(string(m[2]))
	if err1 != nil || err2 != nil {
		return "", false
	}
	return fmt.Sprintf("構成図が大きすぎて、判定用のモデルの入力の上限を超えます（入力 %d トークン、上限 %d トークン）。"+
		"構成図を小さくする（部品をまとめる、判定に関係しない部分を削る）か、別の構成図を用意してください", req, limit), true
}

var errInvalidDecision = &ProviderError{Msg: "判定用のモデルの出力が決められた形式（質問ごとの選択肢）に合いません"}

// roundTrip はローカル LLM に1回問い合わせ、ステータスと本文を返す。
func roundTrip(ctx context.Context, client *http.Client, method, url string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return 0, nil, &ProviderError{Msg: "接続先の URL が不正です"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, connectError(ctx, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, &ProviderError{Msg: "AI の応答を受信できませんでした"}
	}
	if len(data) > maxResponseBytes {
		return 0, nil, &ProviderError{Msg: "AI の応答が大きすぎます"}
	}
	return resp.StatusCode, data, nil
}
