package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func TestAISettingsAPI(t *testing.T) {
	h := newTestServer(t).Handler()
	auth := []reqOpt{withBearer(testToken), withJSON()}
	put := func(body string) int {
		return do(t, h, http.MethodPut, "/api/settings/ai", strings.NewReader(body), auth...).Code
	}
	tests := []struct {
		name string
		body string
		want int
	}{
		{"ローカルの接続先は保存できる", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:e4b"}`, http.StatusOK},
		{"外部の接続先は拒否", `{"baseUrl":"https://api.openai.com/v1","model":"gpt"}`, http.StatusBadRequest},
		{"ホストでの host.docker.internal は拒否", `{"baseUrl":"http://host.docker.internal:11434/v1","model":"m"}`, http.StatusBadRequest},
		{"モデルが空は拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":""}`, http.StatusBadRequest},
		{"Ollama のクラウドモデルは拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:cloud"}`, http.StatusBadRequest},
		{"判定用のモデルがクラウドモデルなら拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"m","judgeModel":"gpt-oss:120b-cloud"}`, http.StatusBadRequest},
		{"画像用のモデルがクラウドモデルなら拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"m","visionModel":"qwen3-vl:235b-cloud"}`, http.StatusBadRequest},
		{"未知の項目は拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"m","apiKey":"x"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := put(tt.body); got != tt.want {
				t.Fatalf("status = %d, want %d", got, tt.want)
			}
		})
	}
	// Cookie で Origin が無い変更は、ほかの API と同じく拒否する
	if w := do(t, h, http.MethodPut, "/api/settings/ai", strings.NewReader(tests[0].body), withCookie(testToken), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なし: status = %d", w.Code)
	}
	w := do(t, h, http.MethodGet, "/api/settings/ai", nil, withBearer(testToken))
	var got ai.LocalSettings
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Model != "gemma4:e4b" {
		t.Fatalf("settings = %+v, err = %v", got, err)
	}
}

func TestAnalysisAPI(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	runID, err := s.Store.CreateScanRun(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.InsertFindings(ctx, []store.Finding{{ScanRunID: runID, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1}}); err != nil {
		t.Fatal(err)
	}
	auth := []reqOpt{withBearer(testToken), withJSON()}

	// モデルが未設定なら受け付けない
	if w := do(t, h, http.MethodPost, "/api/findings/1/analyses", nil, auth...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "ai_not_configured") {
		t.Fatalf("未設定: status = %d, body = %s", w.Code, w.Body)
	}
	if err := s.Analyzer.SaveSettings(ctx, "http://127.0.0.1:11434/v1", "m", "", ""); err != nil {
		t.Fatal(err)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/1/analyses", nil, auth...); w.Code != http.StatusAccepted {
		t.Fatalf("受付: status = %d, body = %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/1/analyses", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("2回目: status = %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/999/analyses", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無い検出結果: status = %d", w.Code)
	}
	for _, body := range []string{`{"maxPriority":-1}`, `{"maxPriority":4}`, `{"maxPriority":null}`, `{}`} {
		if w := do(t, h, http.MethodPost, "/api/scans/1/analyses", strings.NewReader(body), auth...); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d", body, w.Code)
		}
	}
	w := do(t, h, http.MethodGet, "/api/scans/1/analyses/counts", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"queued":1`) {
		t.Fatalf("counts: status = %d, body = %s", w.Code, w.Body)
	}

	// 中止（Issue #140）。待機中のものを中止し、件数を返す。中止するものが無くてもエラーにしない。
	cancels := []struct {
		name, path string
		want       int
		body       string
	}{
		{"検出結果の解析を中止", "/api/findings/1/analyses/cancel", http.StatusOK, `{"canceled":1}`},
		{"2回目は0件", "/api/findings/1/analyses/cancel", http.StatusOK, `{"canceled":0}`},
		{"スキャン単位", "/api/scans/1/analyses/cancel", http.StatusOK, `{"canceled":0}`},
		{"判定", "/api/findings/1/judgements/cancel", http.StatusOK, `{"canceled":0}`},
		{"スキャン単位の判定", "/api/scans/1/judgements/cancel", http.StatusOK, `{"canceled":0}`},
		{"無い検出結果", "/api/findings/999/analyses/cancel", http.StatusNotFound, ""},
		{"無いスキャン", "/api/scans/999/judgements/cancel", http.StatusNotFound, ""},
	}
	for _, tt := range cancels {
		t.Run(tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPost, tt.path, nil, auth...)
			if w.Code != tt.want || !strings.Contains(w.Body.String(), tt.body) {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
		})
	}
	w = do(t, h, http.MethodGet, "/api/scans/1/analyses/counts", nil, auth...)
	if !strings.Contains(w.Body.String(), `"queued":0`) || !strings.Contains(w.Body.String(), `"canceled":1`) {
		t.Fatalf("中止のあとの counts: %s", w.Body)
	}
	var n int
	if err := rawDB(t, s).QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'analysis.cancel'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("監査ログ: %d, %v", n, err)
	}
}

func TestPromptAPI(t *testing.T) {
	h := newTestServer(t).Handler()
	auth := []reqOpt{withBearer(testToken), withJSON()}
	path := "/api/prompts/" + ai.PromptFindingAnalysis

	if w := do(t, h, http.MethodPost, path, strings.NewReader(`{"systemText":"  "}`), auth...); w.Code != http.StatusBadRequest {
		t.Fatalf("空: status = %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, path, strings.NewReader(`{"systemText":"v2"}`), auth...); w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"version":2`) {
		t.Fatalf("追加: status = %d, body = %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/prompts/other", strings.NewReader(`{"systemText":"x"}`), auth...); w.Code != http.StatusNotFound {
		t.Fatalf("未知の名前: status = %d", w.Code)
	}
	var list struct {
		Items []store.Prompt `json:"items"`
		Total int            `json:"total"`
	}
	w := do(t, h, http.MethodGet, path, nil, auth...)
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Total != 2 || list.Items[0].Version != 2 || list.Items[1].SystemText != ai.DefaultPrompt {
		t.Fatalf("list = %+v, err = %v", list, err)
	}
}
