package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #42: replace=true でアップロードすると、取り込みに成功してから古い版を削除する。
// 取り込みに失敗したとき、replace を付けないとき、ほかのプロジェクトのアップロードは消さない。
func TestUploadReplace(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	for _, name := range []string{"p1", "p2"} {
		if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"`+name+`"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
			t.Fatalf("create project: %d %s", w.Code, w.Body)
		}
	}
	upload := func(query, name, content string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return do(t, h, http.MethodPost, "/api/projects/1/uploads"+query, &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
	}
	ids := func(projectID int64) []int64 {
		t.Helper()
		items, _, err := s.Store.ListUploads(ctx, projectID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, u := range items {
			out = append(out, u.ID)
		}
		return out
	}
	equal := func(got []int64, want ...int64) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	// u1、u2 はプロジェクト1、u3 はプロジェクト2
	var olds []store.Upload
	for _, name := range []string{"secret-customer-v1.py", "secret-customer-v2.py"} {
		u, err := s.Ingester.Ingest(ctx, 1, name, strings.NewReader("x = 1\n"))
		if err != nil {
			t.Fatal(err)
		}
		olds = append(olds, u)
	}
	if _, err := s.Ingester.Ingest(ctx, 2, "other.py", strings.NewReader("x = 1\n")); err != nil {
		t.Fatal(err)
	}

	// 古い版を消さないもの
	keeps := []struct {
		name     string
		query    string
		file     string
		wantCode int
		wantIDs  []int64 // 新しい順
	}{
		{"replace の値が不正", "?replace=1", "v3.py", http.StatusBadRequest, []int64{2, 1}},
		{"取り込みに失敗", "?replace=true", "app.exe", http.StatusBadRequest, []int64{2, 1}},
		{"replace なし", "", "v3.py", http.StatusCreated, []int64{4, 2, 1}},
		{"replace=false", "?replace=false", "v4.py", http.StatusCreated, []int64{5, 4, 2, 1}},
	}
	for _, tt := range keeps {
		t.Run(tt.name, func(t *testing.T) {
			if w := upload(tt.query, tt.file, "y = 2\n"); w.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.wantCode, w.Body)
			}
			if got := ids(1); !equal(got, tt.wantIDs...) {
				t.Fatalf("uploads = %v, want %v", got, tt.wantIDs)
			}
		})
	}

	// 置き換え: 新しい版だけが残る
	w := upload("?replace=true", "v5.py", "z = 3\n")
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), "v5.py") {
		t.Fatalf("replace: %d %s", w.Code, w.Body)
	}
	if got := ids(1); !equal(got, 6) {
		t.Fatalf("uploads = %v, want [6]", got)
	}
	if got := ids(2); !equal(got, 3) {
		t.Fatalf("ほかのプロジェクトのアップロードが変わった: %v", got)
	}
	for _, u := range olds {
		for _, p := range []string{s.WS.UploadSourceDir(1, u.ID), filepath.Join(s.WS.UploadsDir(1), u.StoredName)} {
			if _, err := os.Lstat(p); err == nil {
				t.Fatalf("古い版の %s が残っている", p)
			}
		}
	}
	if _, err := os.Lstat(s.WS.UploadSourceDir(1, 6)); err != nil {
		t.Fatalf("新しい版のソースが無い: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.WS.TmpDir(1), "delete-*")); len(left) != 0 {
		t.Fatalf("tmp に削除途中のディレクトリが残っている: %v", left)
	}

	// 監査ログには消した事実だけを残し、ファイル名は残さない
	db := rawDB(t, s)
	rows, err := db.QueryContext(ctx, `SELECT detail FROM audit_logs WHERE action = 'upload.delete' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatal(err)
		}
		if detail != "project=1 replaced_by=6" {
			t.Fatalf("audit detail = %q", detail)
		}
		n++
	}
	if err := rows.Err(); err != nil || n != 4 {
		t.Fatalf("upload.delete の監査ログ = %d 件, err = %v", n, err)
	}

	// スキャンの実行中は、置き換えも受け付けない（ワーカーは動かさないので queued のまま）
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusAccepted {
		t.Fatalf("scan: %d %s", w.Code, w.Body)
	}
	if w := upload("?replace=true", "v6.py", "z = 3\n"); w.Code != http.StatusConflict {
		t.Fatalf("スキャン中の置き換え: %d %s", w.Code, w.Body)
	}
	if got := ids(1); !equal(got, 6) {
		t.Fatalf("スキャン中に uploads が変わった: %v", got)
	}
}
