package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #76: SBOM の再照合の API。
func TestRecheckAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}
	for _, name := range []string{"p1", "p2"} {
		if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"`+name+`"}`), auth...); w.Code != http.StatusCreated {
			t.Fatal(w.Body)
		}
	}
	errCode := func(body []byte) string {
		var e errorBody
		_ = json.Unmarshal(body, &e)
		return e.Error.Code
	}

	// スキャンが無いプロジェクトは、再照合できない。
	if w := do(t, h, http.MethodPost, "/api/projects/2/recheck", nil, auth...); w.Code != http.StatusConflict || errCode(w.Body.Bytes()) != "no_sbom" {
		t.Fatalf("スキャンなし: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/99/recheck", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いプロジェクト: %d", w.Code)
	}

	// SBOM を残したスキャンを用意する（SAST の検出が1件）。
	baseID, err := s.Store.CreateScanRunFor(ctx, 1, "u1", store.RunScope{}, []store.NewTask{
		{Tool: "semgrep", Category: scan.CategorySAST, Image: "img"},
		{Tool: "trivy", Category: scan.CategorySCA, Image: "img"},
	})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := s.Store.GetScanRun(ctx, baseID)
	zero := 0
	for _, task := range base.Tasks {
		if err := s.Store.FinishScanTask(ctx, task.ID, store.StatusSucceeded, &zero, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Store.InsertFindings(ctx, []store.Finding{{
		ScanRunID: baseID, ProjectID: 1, Tool: "semgrep", Category: scan.CategorySAST, RuleID: "x.y", Title: "t",
		Severity: "high", Priority: 1, FilePath: "u1/a.py", Fingerprint: "fp1",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.FinishScanRun(ctx, baseID, store.StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	// SBOM の記録が無いうちは、再照合できない（この機能より前のスキャン）。
	if w := do(t, h, http.MethodPost, "/api/projects/1/recheck", nil, auth...); w.Code != http.StatusConflict || errCode(w.Body.Bytes()) != "no_sbom" {
		t.Fatalf("SBOM なし: %d %s", w.Code, w.Body)
	}
	dir := filepath.Join(s.WS.RunDir(1, baseID), "trivy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, scan.SBOMFile), []byte(`{"bomFormat":"CycloneDX"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetScanRunSBOM(ctx, baseID); err != nil {
		t.Fatal(err)
	}

	w := do(t, h, http.MethodPost, "/api/projects/1/recheck", nil, auth...)
	var run store.ScanRun
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil || w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if run.Kind != store.KindRecheck || run.BaseRunID == nil || *run.BaseRunID != baseID || run.Status != store.StatusQueued || run.Counts.Total != 1 {
		t.Fatalf("run = %+v", run)
	}
	// 元のスキャンの一覧にも、種類と SBOM の有無が出る。
	w = do(t, h, http.MethodGet, "/api/projects/1/scans", nil, auth...)
	if !strings.Contains(w.Body.String(), `"kind":"recheck"`) || !strings.Contains(w.Body.String(), `"hasSbom":true`) {
		t.Fatalf("一覧: %s", w.Body)
	}
	// 実行中は、二重に受け付けない。
	if w := do(t, h, http.MethodPost, "/api/projects/1/recheck", nil, auth...); w.Code != http.StatusConflict || errCode(w.Body.Bytes()) != "scan_active" {
		t.Fatalf("二重: %d %s", w.Code, w.Body)
	}
	if n := auditCount(t, s, `action = 'scan.recheck' AND detail = 'base=1'`); n != 1 {
		t.Fatalf("監査ログ: %d", n)
	}
	// 認証と Origin の検証を通る。
	if w := do(t, h, http.MethodPost, "/api/projects/1/recheck", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("認証なし: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/recheck", nil, withCookie(testToken), withOrigin("http://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("別の Origin: %d", w.Code)
	}
}
