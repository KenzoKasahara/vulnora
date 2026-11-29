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

// Issue #122: スキャンが残した SBOM を、そのままダウンロードできる。
func TestSBOMAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withBearer(testToken)}
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: `顧客"; filename="evil.html`}); err != nil {
		t.Fatal(err)
	}
	run, err := s.Store.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "trivy", Category: scan.CategorySCA, Image: "img"}})
	if err != nil {
		t.Fatal(err)
	}
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	dir := filepath.Dir(s.Scanner.SBOMPath(1, run))

	tests := []struct {
		name    string
		prepare func(t *testing.T)
		target  string
		opts    []reqOpt
		want    int
	}{
		{"SBOM の記録が無い", func(t *testing.T) {}, "/api/scans/1/sbom", auth, http.StatusNotFound},
		{"記録はあるがファイルが無い（保存件数を超えて消えたなど）", func(t *testing.T) {
			if err := s.Store.SetScanRunSBOM(ctx, run); err != nil {
				t.Fatal(err)
			}
		}, "/api/scans/1/sbom", auth, http.StatusNotFound},
		{"シンボリックリンクは返さない", func(t *testing.T) {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "outside.json")
			if err := os.WriteFile(outside, []byte(`{"secret":"x"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, s.Scanner.SBOMPath(1, run)); err != nil {
				t.Skipf("シンボリックリンクを作れない環境: %v", err)
			}
		}, "/api/scans/1/sbom", auth, http.StatusNotFound},
		{"無いスキャン", func(t *testing.T) {}, "/api/scans/999/sbom", auth, http.StatusNotFound},
		{"ログインしていない", func(t *testing.T) {}, "/api/scans/1/sbom", nil, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.prepare(t)
			if w := do(t, h, http.MethodGet, tt.target, nil, tt.opts...); w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
		})
	}

	// 通常のファイルなら、中身をそのまま返す。
	_ = os.Remove(s.Scanner.SBOMPath(1, run))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Scanner.SBOMPath(1, run), sbom, 0o600); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, http.MethodGet, "/api/scans/1/sbom", nil, auth...)
	if w.Code != http.StatusOK || w.Body.String() != string(sbom) {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/vnd.cyclonedx+json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="vulnora-sbom-p1-scan1.cdx.json"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}

	// format=spdx は、保存してある CycloneDX を変換して返す（Issue #126）。docker の代わりに fakeSPDXRunner を使う。
	runner := &fakeSPDXRunner{}
	s.Scanner.Runner = runner
	spdxTests := []struct {
		name     string
		target   string
		mode     string
		wantCode int
		wantType string
		wantBody string
	}{
		{"SPDX", "/api/scans/1/sbom?format=spdx", "ok", http.StatusOK, "application/spdx+json", `"spdxVersion":"SPDX-2.3"`},
		{"CycloneDX を明示", "/api/scans/1/sbom?format=cyclonedx", "ok", http.StatusOK, "application/vnd.cyclonedx+json", `"bomFormat":"CycloneDX"`},
		{"不明な形式", "/api/scans/1/sbom?format=xml", "ok", http.StatusBadRequest, "", "invalid_input"},
		{"イメージが無い", "/api/scans/1/sbom?format=spdx", "noImage", http.StatusServiceUnavailable, "", "update-db"},
		{"出力が SPDX でない", "/api/scans/1/sbom?format=spdx", "notSPDX", http.StatusInternalServerError, "", "spdx_failed"},
	}
	for _, tt := range spdxTests {
		t.Run(tt.name, func(t *testing.T) {
			runner.mode = tt.mode
			w := do(t, h, http.MethodGet, tt.target, nil, auth...)
			if w.Code != tt.wantCode || !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("status = %d, body = %.200s", w.Code, w.Body)
			}
			if tt.wantType != "" && w.Header().Get("Content-Type") != tt.wantType {
				t.Fatalf("Content-Type = %q", w.Header().Get("Content-Type"))
			}
		})
	}
	runner.mode = "ok"
	if w := do(t, h, http.MethodGet, "/api/scans/1/sbom?format=spdx", nil, auth...); w.Header().Get("Content-Disposition") != `attachment; filename="vulnora-sbom-p1-scan1.spdx.json"` {
		t.Fatalf("Content-Disposition = %q", w.Header().Get("Content-Disposition"))
	}
	// 保存してある CycloneDX は書き換えない。
	if got, _ := os.ReadFile(s.Scanner.SBOMPath(1, run)); string(got) != string(sbom) {
		t.Fatalf("保存してある SBOM が変わった: %s", got)
	}

	db := rawDB(t, s)
	var n int
	// CycloneDX を3回（そのまま、明示、不明な形式は数えない）と SPDX を2回出力した。
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'sbom.export' AND target_id = ?`, run).Scan(&n); err != nil || n != 4 {
		t.Fatalf("audit = %d, err = %v", n, err)
	}
}

// fakeSPDXRunner は docker CLI の代わりをする。create で /out にマウントされたディレクトリへ SPDX を書く。
type fakeSPDXRunner struct {
	mode string // ok、noImage、notSPDX
}

func (f *fakeSPDXRunner) Run(_ context.Context, _ string, args []string) (scan.Result, error) {
	switch args[0] {
	case "create":
		if f.mode == "noImage" {
			return scan.Result{ExitCode: 1}, nil
		}
		body := `{"spdxVersion":"SPDX-2.3","packages":[]}`
		if f.mode == "notSPDX" {
			body = `{"bomFormat":"CycloneDX"}`
		}
		for _, a := range args {
			if dir, ok := strings.CutSuffix(strings.TrimPrefix(a, "type=bind,source="), ",target=/out"); ok {
				_ = os.WriteFile(filepath.Join(dir, "sbom.spdx.json"), []byte(body), 0o600)
			}
		}
		return scan.Result{Stdout: "c1\n"}, nil
	case "inspect":
		return scan.Result{Stdout: "exited 0\n"}, nil
	}
	return scan.Result{}, nil
}
