package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #29: レポートは終わったスキャンだけ出力でき、ファイル名はサーバーが決める。出力は監査ログに残す。
func TestReportAPI(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: `顧客"; filename="evil.html`}); err != nil {
		t.Fatal(err)
	}
	run, _ := s.Store.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "semgrep", Category: "sast", Image: "docker.io/semgrep/semgrep:1.179.0@sha256:x"}})
	auth := []reqOpt{withBearer(testToken)}

	if w := do(t, h, http.MethodGet, "/api/scans/1/report", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("実行中のスキャン: %d", w.Code)
	}
	_ = s.Store.InsertFindings(ctx, []store.Finding{{ScanRunID: run, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t",
		Message: "secret-in-message", Severity: "high", Priority: 1, Fingerprint: "f"}})
	ts, _ := s.Store.ListScanTasks(ctx, run)
	_ = s.Store.FinishScanTask(ctx, ts[0].ID, store.StatusSucceeded, nil, 1, "")
	_ = s.Store.FinishScanRun(ctx, run, store.StatusSucceeded, "")

	w := do(t, h, http.MethodGet, "/api/scans/1/report", nil, auth...)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	cd := w.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="vulnora-report-p1-scan1-`) || strings.Contains(cd, "evil") {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	body := w.Body.String()
	if !strings.HasPrefix(body, "---\nmarp: true\n") || strings.Contains(body, "secret-in-message") {
		t.Fatalf("body = %.200s", body)
	}

	for _, target := range []string{"/api/scans/999/report", "/api/scans/x/report"} {
		if w := do(t, h, http.MethodGet, target, nil, auth...); w.Code != http.StatusNotFound && w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", target, w.Code)
		}
	}
	if w := do(t, h, http.MethodGet, "/api/scans/1/report", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("トークンなし: %d", w.Code)
	}

	db := rawDB(t, s)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'report.export' AND target_id = 1`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit = %d, err = %v", n, err)
	}
}
