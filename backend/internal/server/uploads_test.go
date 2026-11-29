package server

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #17: アップロードを削除すると、DB の記録、元のファイル、展開済みのソースが消える。
func TestDeleteUpload(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	for _, name := range []string{"p1", "p2"} {
		if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"`+name+`"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
			t.Fatalf("create project: %d %s", w.Code, w.Body)
		}
	}
	ingest := func(projectID int64, name string) store.Upload {
		t.Helper()
		u, err := s.Ingester.Ingest(ctx, projectID, name, strings.NewReader("x = 1\n"))
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	u1 := ingest(1, "secret-customer-v1.py")
	u2 := ingest(1, "secret-customer-v2.py")
	u3 := ingest(2, "other.py")

	exists := func(p string) bool {
		_, err := os.Lstat(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	files := func(u store.Upload) []string {
		return []string{
			s.WS.UploadSourceDir(u.ProjectID, u.ID),
			filepath.Join(s.WS.UploadsDir(u.ProjectID), u.StoredName),
		}
	}
	for _, u := range []store.Upload{u1, u2, u3} {
		for _, p := range files(u) {
			if !exists(p) {
				t.Fatalf("前提: %s が無い", p)
			}
		}
	}

	// 受け付けないもの。どれもファイルを消さない
	rejects := []struct {
		name     string
		target   string
		wantCode int
	}{
		{"ほかのプロジェクトのアップロード", "/api/projects/1/uploads/3", http.StatusNotFound},
		{"無いプロジェクト", "/api/projects/9/uploads/1", http.StatusNotFound},
		{"無いアップロード", "/api/projects/1/uploads/99", http.StatusNotFound},
		{"数字でない ID", "/api/projects/1/uploads/abc", http.StatusBadRequest},
		{"0 の ID", "/api/projects/1/uploads/0", http.StatusBadRequest},
	}
	for _, tt := range rejects {
		t.Run(tt.name, func(t *testing.T) {
			if w := do(t, h, http.MethodDelete, tt.target, nil, auth...); w.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.wantCode, w.Body)
			}
		})
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/1", nil, withCookie(testToken)); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なしの削除: %d", w.Code)
	}

	// スキャンの実行中は削除できない（ワーカーは動かさないので queued のまま）
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusAccepted {
		t.Fatalf("scan: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/1", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("スキャン中の削除: %d %s", w.Code, w.Body)
	}
	if err := s.Store.FinishScanRun(ctx, 1, "failed", "test"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []store.Upload{u1, u2, u3} {
		for _, p := range files(u) {
			if !exists(p) {
				t.Fatalf("拒否したのに %s が消えている", p)
			}
		}
	}

	// u1 を削除する
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	for _, p := range files(u1) {
		if exists(p) {
			t.Fatalf("%s が残っている", p)
		}
	}
	for _, u := range []store.Upload{u2, u3} {
		for _, p := range files(u) {
			if !exists(p) {
				t.Fatalf("ほかのアップロードの %s が消えている", p)
			}
		}
	}
	if left, _ := filepath.Glob(filepath.Join(s.WS.TmpDir(1), "delete-*")); len(left) != 0 {
		t.Fatalf("tmp に削除途中のディレクトリが残っている: %v", left)
	}
	w := do(t, h, http.MethodGet, "/api/projects/1/uploads", nil, auth...)
	if strings.Contains(w.Body.String(), "v1.py") || !strings.Contains(w.Body.String(), "v2.py") {
		t.Fatalf("uploads list: %s", w.Body)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("2回目の削除: %d", w.Code)
	}

	// 監査ログには消した事実だけを残し、ファイル名は残さない
	db := rawDB(t, s)
	var detail string
	if err := db.QueryRowContext(ctx, `SELECT detail FROM audit_logs WHERE action = 'upload.delete' AND target_id = 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, "secret-customer") || strings.Contains(detail, u1.StoredName) {
		t.Fatalf("audit detail = %q", detail)
	}

	// 最後の1件も消すと、スキャン対象が無くなる
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/2", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("delete u2: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "no_source") {
		t.Fatalf("scan without uploads: %d %s", w.Code, w.Body)
	}
}
