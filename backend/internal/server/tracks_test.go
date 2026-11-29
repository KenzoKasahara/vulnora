package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func TestTrackAPI(t *testing.T) {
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
	if err := s.Store.InsertFindings(ctx, []store.Finding{
		{ScanRunID: runID, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1, Fingerprint: "fp"},
		{ScanRunID: runID, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "old", Title: "t", Severity: "high", Priority: 1}, // #15 より前の形
	}); err != nil {
		t.Fatal(err)
	}
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}
	put := func(body string, opts ...reqOpt) (int, string) {
		w := do(t, h, http.MethodPut, "/api/findings/1/track", strings.NewReader(body), opts...)
		return w.Code, w.Body.String()
	}

	w := do(t, h, http.MethodGet, "/api/findings/1/track", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"open"`) {
		t.Fatalf("get: status = %d, body = %s", w.Code, w.Body)
	}

	tests := []struct {
		name     string
		body     string
		opts     []reqOpt
		wantCode int
		wantBody string
	}{
		{"認証なし", `{"status":"in_progress"}`, []reqOpt{withOrigin(testOrig), withJSON()}, http.StatusUnauthorized, "unauthorized"},
		{"Origin なし（Cookie）", `{"status":"in_progress"}`, []reqOpt{withCookie(testToken), withJSON()}, http.StatusForbidden, "invalid_origin"},
		{"例外に理由なし", `{"status":"accepted"}`, auth, http.StatusBadRequest, "理由が必要"},
		{"不明なステータス", `{"status":"done"}`, auth, http.StatusBadRequest, "status が不正"},
		{"未知のフィールド", `{"status":"open","assignee":"x"}`, auth, http.StatusBadRequest, "JSON が不正"},
		{"優先度の上書きに理由なし", `{"status":"open","priorityOverride":1}`, auth, http.StatusBadRequest, "理由が必要"},
		{"例外（理由と有効期限あり）", `{"status":"accepted","statusReason":"社内限定","exceptionExpiresOn":"2999-12-31","priorityOverride":2,"priorityReason":"影響小","note":"方針メモ","dueOn":"2026-12-01"}`, auth, http.StatusOK, `"status":"accepted"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := put(tt.body, tt.opts...)
			if code != tt.wantCode || !strings.Contains(body, tt.wantBody) {
				t.Fatalf("status = %d, body = %s", code, body)
			}
		})
	}

	var resp trackResponse
	w = do(t, h, http.MethodGet, "/api/findings/1/track", nil, auth...)
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Track.Status != store.TrackAccepted || resp.Track.Note != "方針メモ" || len(resp.Events) != 5 {
		t.Fatalf("resp = %+v", resp)
	}

	// 監査ログには変えた項目だけを残し、理由やメモの本文は残さない
	db := rawDB(t, s)
	var detail string
	if err := db.QueryRowContext(ctx, `SELECT detail FROM audit_logs WHERE action = 'finding.track.update'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "status") || strings.Contains(detail, "社内限定") || strings.Contains(detail, "方針メモ") {
		t.Fatalf("audit detail = %q", detail)
	}

	// 一覧: ステータスで絞り込め、上書き後の優先度を返す
	w = do(t, h, http.MethodGet, "/api/scans/1/findings?status=accepted", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"total":1`) || !strings.Contains(w.Body.String(), `"effectivePriority":2`) {
		t.Fatalf("list: status = %d, body = %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/scans/1/findings?status=done", nil, auth...); w.Code != http.StatusBadRequest {
		t.Fatalf("不正な status: %d", w.Code)
	}

	// 識別子の無い検出結果にはステータスを付けられない
	if w := do(t, h, http.MethodGet, "/api/findings/2/track", nil, auth...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "not_tracked") {
		t.Fatalf("not tracked: status = %d, body = %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/findings/999/track", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無い検出結果: %d", w.Code)
	}
}

func TestMissingAPI(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	tasks := []store.NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}}
	mk := func(run int64, fp string) store.Finding {
		return store.Finding{ScanRunID: run, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: fp, Title: "t", Severity: "high", Priority: 1, Fingerprint: fp}
	}
	finish := func(run int64) {
		ts, _ := s.Store.ListScanTasks(ctx, run)
		for _, tk := range ts {
			_ = s.Store.FinishScanTask(ctx, tk.ID, store.StatusSucceeded, nil, 0, "")
		}
		_ = s.Store.FinishScanRun(ctx, run, store.StatusSucceeded, "")
	}
	run1, _ := s.Store.CreateScanRun(ctx, 1, tasks)
	_ = s.Store.InsertFindings(ctx, []store.Finding{mk(run1, "a"), mk(run1, "b")})
	finish(run1)
	run2, _ := s.Store.CreateScanRun(ctx, 1, tasks)
	auth := []reqOpt{withBearer(testToken)}

	// 実行中のスキャンとは比べない
	if w := do(t, h, http.MethodGet, "/api/scans/2/missing", nil, auth...); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Fatalf("実行中: status = %d, body = %s", w.Code, w.Body)
	}
	_ = s.Store.InsertFindings(ctx, []store.Finding{mk(run2, "a")})
	finish(run2)
	w := do(t, h, http.MethodGet, "/api/scans/2/missing", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"total":1`) || !strings.Contains(w.Body.String(), `"ruleId":"b"`) ||
		!strings.Contains(w.Body.String(), `"previousScanId":1`) {
		t.Fatalf("missing: status = %d, body = %s", w.Code, w.Body)
	}
	// 1回目には前回が無い
	if w := do(t, h, http.MethodGet, "/api/scans/1/missing", nil, auth...); !strings.Contains(w.Body.String(), `"previousScanId":0`) {
		t.Fatalf("前回なし: body = %s", w.Body)
	}
}
