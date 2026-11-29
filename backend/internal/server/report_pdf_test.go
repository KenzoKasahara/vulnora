package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// fakePDFRunner は docker CLI の代わりをする。create で /out にマウントされたディレクトリへ PDF を書く。
type fakePDFRunner struct {
	noImage bool
	creates int
}

func (f *fakePDFRunner) Run(_ context.Context, _ string, args []string) (scan.Result, error) {
	switch args[0] {
	case "create":
		f.creates++
		if f.noImage {
			return scan.Result{ExitCode: 1}, nil
		}
		for _, a := range args {
			if dir, ok := strings.CutSuffix(strings.TrimPrefix(a, "type=bind,source="), ",target=/out"); ok {
				_ = os.WriteFile(filepath.Join(dir, "report.pdf"), []byte("%PDF-1.7\nfake"), 0o600)
			}
		}
		return scan.Result{Stdout: "c1\n"}, nil
	case "inspect":
		return scan.Result{Stdout: "exited 0\n"}, nil
	}
	return scan.Result{}, nil
}

// Issue #40: format=pdf で PDF を返す。format は md と pdf だけを受け付け、イメージが無いときは update-db を案内する。
func TestReportPDF(t *testing.T) {
	s := newTestServer(t)
	runner := &fakePDFRunner{}
	s.Scanner.Runner = runner
	h := s.Handler()
	ctx := context.Background()
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	run, _ := s.Store.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "semgrep", Category: "sast", Image: "img@sha256:x"}})
	auth := []reqOpt{withBearer(testToken)}

	if w := do(t, h, http.MethodGet, "/api/scans/1/report?format=pdf", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("実行中のスキャン: %d", w.Code)
	}
	ts, _ := s.Store.ListScanTasks(ctx, run)
	_ = s.Store.FinishScanTask(ctx, ts[0].ID, store.StatusSucceeded, nil, 0, "")
	_ = s.Store.FinishScanRun(ctx, run, store.StatusSucceeded, "")

	tests := []struct {
		name     string
		target   string
		opts     []reqOpt
		noImage  bool
		wantCode int
		wantType string
		wantExt  string
		wantBody string
	}{
		{"PDF", "/api/scans/1/report?format=pdf", auth, false, http.StatusOK, "application/pdf", `.pdf"`, "%PDF-"},
		{"Markdown を明示", "/api/scans/1/report?format=md", auth, false, http.StatusOK, "text/markdown; charset=utf-8", `.md"`, "---\nmarp: true"},
		{"既定は Markdown", "/api/scans/1/report", auth, false, http.StatusOK, "text/markdown; charset=utf-8", `.md"`, "---\nmarp: true"},
		{"不明な形式", "/api/scans/1/report?format=html", auth, false, http.StatusBadRequest, "", "", "invalid_input"},
		{"形式に余分な文字", "/api/scans/1/report?format=pdf%22x", auth, false, http.StatusBadRequest, "", "", "invalid_input"},
		{"イメージが無い", "/api/scans/1/report?format=pdf", auth, true, http.StatusServiceUnavailable, "", "", "update-db"},
		{"トークンなし", "/api/scans/1/report?format=pdf", nil, false, http.StatusUnauthorized, "", "", "unauthorized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner.noImage = tt.noImage
			w := do(t, h, http.MethodGet, tt.target, nil, tt.opts...)
			if w.Code != tt.wantCode {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			if !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("body = %.200s", w.Body)
			}
			if tt.wantCode != http.StatusOK {
				return
			}
			if ct := w.Header().Get("Content-Type"); ct != tt.wantType {
				t.Fatalf("Content-Type = %q", ct)
			}
			cd := w.Header().Get("Content-Disposition")
			if !strings.HasPrefix(cd, `attachment; filename="vulnora-report-p1-scan1-`) || !strings.HasSuffix(cd, tt.wantExt) {
				t.Fatalf("Content-Disposition = %q", cd)
			}
		})
	}
	// Markdown の出力ではコンテナを動かさない（PDF の成功1回と、イメージが無い1回だけ）。
	if runner.creates != 2 {
		t.Fatalf("コンテナの作成回数 = %d", runner.creates)
	}

	// 出力した形式だけを監査ログに残す。失敗した出力は残さない。
	db := rawDB(t, s)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'report.export' AND detail = 'format=pdf'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit(pdf) = %d, err = %v", n, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'report.export'`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit(all) = %d, err = %v", n, err)
	}
}
