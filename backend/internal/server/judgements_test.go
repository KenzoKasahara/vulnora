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

// Issue #38: 構成図を考慮した優先度の判定の API。
func TestJudgementAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	jsonAuth := append([]reqOpt{withJSON()}, auth...)

	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p"}`), jsonAuth...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d", w.Code)
	}
	runID, err := s.Store.CreateScanRun(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.InsertFindings(ctx, []store.Finding{
		{ScanRunID: runID, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "a", Title: "a", Severity: "high", Priority: 1},
		{ScanRunID: runID, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "b", Title: "b", Severity: "low", Priority: 3},
	}); err != nil {
		t.Fatal(err)
	}

	// 構成図が無いと受け付けない。
	if w := do(t, h, http.MethodPost, "/api/findings/1/judgements", nil, auth...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no_diagram") {
		t.Fatalf("構成図なし: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/scans/1/judgements", strings.NewReader(`{"maxPriority":2}`), jsonAuth...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no_diagram") {
		t.Fatalf("構成図なしの一括: %d %s", w.Code, w.Body)
	}
	if _, err := s.Store.SaveDiagram(ctx, store.Diagram{ProjectID: 1, Origin: store.DiagramOriginIaC, Mermaid: "flowchart LR\n  a[web] --> b[db]"}); err != nil {
		t.Fatal(err)
	}

	// 1件の受付（ワーカーは動かさないので、待機中のまま）。
	w := do(t, h, http.MethodPost, "/api/findings/1/judgements", nil, auth...)
	if w.Code != http.StatusAccepted {
		t.Fatalf("受付: %d %s", w.Code, w.Body)
	}
	var j store.Judgement
	if err := json.Unmarshal(w.Body.Bytes(), &j); err != nil || j.Status != store.StatusQueued || j.Priority != nil || j.FindingID != 1 {
		t.Fatalf("judgement = %+v, err = %v", j, err)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/1/judgements", nil, auth...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "judgement_active") {
		t.Fatalf("二重の受付: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/99/judgements", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無い検出結果: %d", w.Code)
	}

	// 一括の受付。入力値を検証する。
	for name, body := range map[string]string{"範囲外": `{"maxPriority":4}`, "負": `{"maxPriority":-1}`, "省略": `{}`, "知らない項目": `{"maxPriority":1,"model":"x"}`} {
		if w := do(t, h, http.MethodPost, "/api/scans/1/judgements", strings.NewReader(body), jsonAuth...); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := do(t, h, http.MethodPost, "/api/scans/9/judgements", strings.NewReader(`{"maxPriority":1}`), jsonAuth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いスキャン: %d", w.Code)
	}
	w = do(t, h, http.MethodPost, "/api/scans/1/judgements", strings.NewReader(`{"maxPriority":3}`), jsonAuth...)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"queued":1`) {
		t.Fatalf("一括: %d %s", w.Code, w.Body)
	}
	w = do(t, h, http.MethodGet, "/api/scans/1/judgements/counts", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"queued":2`) {
		t.Fatalf("件数: %d %s", w.Code, w.Body)
	}

	// 成功した判定は一覧に提案として出るが、検出結果の優先度は変わらない。
	if err := s.Store.StartJudgement(ctx, j.ID, "nimble"); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.FinishJudgement(ctx, j.ID, store.JudgementResult{Priority: 0, PriorityConfidence: 0.8, Component: "web", Exposure: "external"}); err != nil {
		t.Fatal(err)
	}
	w = do(t, h, http.MethodGet, "/api/findings/1/judgements", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"priority":0`) || !strings.Contains(w.Body.String(), `"component":"web"`) {
		t.Fatalf("一覧: %d %s", w.Code, w.Body)
	}
	w = do(t, h, http.MethodGet, "/api/scans/1/findings", nil, auth...)
	var list struct {
		Items []store.Finding `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Items) != 2 {
		t.Fatalf("findings: %v %s", err, w.Body)
	}
	if f := list.Items[0]; f.ID != 1 || f.Priority != 1 || f.EffectivePriority != 1 || f.SuggestedPriority == nil || *f.SuggestedPriority != 0 {
		t.Fatalf("検出結果の優先度が変わったか、提案が出ていない: %+v", f)
	}
	if list.Items[1].SuggestedPriority != nil {
		t.Fatalf("判定していない検出に提案が出ている: %+v", list.Items[1])
	}

	// 認証と Origin の検証を通る。
	if w := do(t, h, http.MethodGet, "/api/findings/1/judgements", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("トークンなし: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/2/judgements", nil, withCookie(testToken), withOrigin("http://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin: %d", w.Code)
	}
}

// 判定用のモデルは、解析用のモデルとは別に設定できる。指定が無ければ既定値（nimble）。
func TestJudgeModelSetting(t *testing.T) {
	h := newTestServer(t).Handler()
	auth := []reqOpt{withBearer(testToken), withJSON()}
	get := func() ai.LocalSettings {
		t.Helper()
		var got ai.LocalSettings
		w := do(t, h, http.MethodGet, "/api/settings/ai", nil, withBearer(testToken))
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := get(); got.JudgeModel != ai.DefaultJudgeModel {
		t.Fatalf("既定値: %+v", got)
	}
	tests := []struct {
		name, body, wantJudge string
		want                  int
	}{
		{"指定なしは既定値", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:e4b"}`, "nimble", http.StatusOK},
		{"別のモデル", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:e4b","judgeModel":"nimble-v3:9b"}`, "nimble-v3:9b", http.StatusOK},
		{"空白を含む名前は拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:e4b","judgeModel":"a b"}`, "nimble-v3:9b", http.StatusBadRequest},
		{"長すぎる名前は拒否", `{"baseUrl":"http://127.0.0.1:11434/v1","model":"gemma4:e4b","judgeModel":"` + strings.Repeat("a", 201) + `"}`, "nimble-v3:9b", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := do(t, h, http.MethodPut, "/api/settings/ai", strings.NewReader(tt.body), auth...); w.Code != tt.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.want, w.Body)
			}
			if got := get(); got.JudgeModel != tt.wantJudge || got.Model != "gemma4:e4b" {
				t.Fatalf("settings = %+v", got)
			}
		})
	}
}
