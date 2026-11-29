package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Ollama のクラウドモデル（Issue #131）。
//
// Ollama は、タグが cloud のモデル（例: gemma4:cloud）と、タグが -cloud で終わるモデル（例: gpt-oss:120b-cloud）を、
// ollama.com のサーバーで動かす。接続先がループバックでも、解析する内容が PC の外に出て、外部 AI への送信の制御
// （機密区分、送信レベル、プレビューと確認、送信ログ。Issue #6）を通らない。そのため、ローカル LLM には使わせない。
//
// 判定は2段にする。
//   - 名前: 接続先に問い合わせずに判定できる。llama.cpp server や LM Studio にも同じ規則を当てる
//   - Ollama の API（POST /api/show の remote_host、remote_model）: クラウドモデルを別名で写した（ollama cp）ものも見つける。
//     Ollama でない接続先や、問い合わせに失敗したときは、クラウドモデルではない扱いにする（名前の判定だけが効く）。
//     このとき Ollama 側で OLLAMA_NO_CLOUD=1 を設定しておけば、クラウドモデルはそもそも動かない（README）

// IsCloudModelName は、モデル名が Ollama のクラウドモデルの名前かを返す。
func IsCloudModelName(name string) bool {
	n := strings.ToLower(name)
	i := strings.LastIndex(n, ":")
	// hf.co/org/model のように / を含む名前では、最後の / より後ろの : だけをタグの区切りとみなす。
	if i < 0 || i < strings.LastIndex(n, "/") {
		return false
	}
	tag := n[i+1:]
	return tag == "cloud" || strings.HasSuffix(tag, "-cloud")
}

// OllamaRemoteModel は、Ollama の API で、モデルが ollama.com で動くもの（クラウドモデル）かを確かめる。
// baseURL は OpenAI 互換 API の URL（例: http://127.0.0.1:11434/v1）。Ollama でない接続先や失敗は false を返す。
func OllamaRemoteModel(ctx context.Context, client *http.Client, baseURL, model string) bool {
	base := strings.TrimSuffix(strings.TrimRight(baseURL, "/"), "/v1")
	body, err := json.Marshal(map[string]string{"model": model})
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	status, data, err := roundTrip(ctx, client, http.MethodPost, base+"/api/show", body)
	if err != nil || status != http.StatusOK {
		return false
	}
	var r struct {
		RemoteHost  string `json:"remote_host"`
		RemoteModel string `json:"remote_model"`
	}
	if json.Unmarshal(data, &r) != nil {
		return false
	}
	return r.RemoteHost != "" || r.RemoteModel != ""
}

// cloudModelMessage は、クラウドモデルを拒否するときの利用者向けの理由。
func cloudModelMessage(model string) string {
	return fmt.Sprintf("%s は Ollama のクラウドモデルのため使えません。解析する内容が ollama.com に送られ、外部 AI への送信の制御を通らないためです。PC で動くモデルを選んでください", model)
}

// cloudModel は、model がクラウドモデルなら利用者向けの理由を返す。空の model は判定しない。
func (a *Analyzer) cloudModel(ctx context.Context, baseURL, model string) string {
	if model == "" {
		return ""
	}
	if IsCloudModelName(model) || (a.IsRemoteModel != nil && a.IsRemoteModel(ctx, baseURL, model)) {
		return cloudModelMessage(model)
	}
	return ""
}

// CheckModels は、設定を保存する前に、どのモデルもクラウドモデルでないことを確かめる。問題があれば利用者向けの理由を返す。
// ValidateSettings（名前だけで判定する）のあとに呼ぶ。
func (a *Analyzer) CheckModels(ctx context.Context, baseURL string, models ...string) string {
	for _, m := range models {
		if msg := a.cloudModel(ctx, baseURL, m); msg != "" {
			return msg
		}
	}
	return ""
}
