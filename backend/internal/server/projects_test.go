package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// Issue #27、#109: プロジェクトの作成と変更で目標日を受け取り、入力値を検証する。
func TestProjectTargetDateAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}

	create := []struct {
		name string
		body string
		want int
	}{
		{"目標日なし", `{"name":"a"}`, http.StatusCreated},
		{"目標日あり", `{"name":"b","targetDate":"2027-03-31"}`, http.StatusCreated},
		{"存在しない日付", `{"name":"c","targetDate":"2027-02-30"}`, http.StatusBadRequest},
		{"形式が違う", `{"name":"c","targetDate":"2027/03/31"}`, http.StatusBadRequest},
		{"時刻つき", `{"name":"c","targetDate":"2027-03-31T00:00:00Z"}`, http.StatusBadRequest},
		{"名前が空", `{"name":" ","targetDate":"2027-03-31"}`, http.StatusBadRequest},
		{"知らない項目", `{"name":"c","contractEnd":"2027-03-31"}`, http.StatusBadRequest},
	}
	for _, tt := range create {
		t.Run("作成/"+tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(tt.body), auth...)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
		})
	}

	update := []struct {
		name   string
		target string
		body   string
		want   int
		ends   string
	}{
		{"目標日を設定", "/api/projects/1", `{"name":"a","targetDate":"2020-01-31"}`, http.StatusOK, "2020-01-31"},
		{"不正な日付は拒否", "/api/projects/1", `{"name":"a","targetDate":"20200131"}`, http.StatusBadRequest, ""},
		{"目標日を外す", "/api/projects/2", `{"name":"b"}`, http.StatusOK, ""},
		{"存在しないプロジェクト", "/api/projects/999", `{"name":"x"}`, http.StatusNotFound, ""},
	}
	for _, tt := range update {
		t.Run("変更/"+tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPut, tt.target, strings.NewReader(tt.body), auth...)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
			if w.Code != http.StatusOK {
				return
			}
			var got struct {
				TargetDate    string `json:"targetDate"`
				TargetOverdue bool   `json:"targetOverdue"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.TargetDate != tt.ends || got.TargetOverdue != (tt.ends == "2020-01-31") {
				t.Fatalf("got = %+v", got)
			}
		})
	}

	// 別 Origin からの変更は拒否する（CSRF）
	if w := do(t, h, http.MethodPut, "/api/projects/1", strings.NewReader(`{"name":"evil"}`),
		withCookie(testToken), withOrigin("http://evil.example"), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin: %d", w.Code)
	}

	// 監査ログには変わった項目の名前だけを残し、値（日付やプロジェクト名）は残さない
	db := rawDB(t, s)
	var detail string
	if err := db.QueryRowContext(ctx, `SELECT detail FROM audit_logs WHERE action = 'project.update' AND target_id = 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if detail != "targetDate" {
		t.Fatalf("audit detail = %q", detail)
	}
}

// Issue #144: データ保存先に同じ番号のフォルダーが残っていれば、プロジェクトを作らず、残っていたファイルにも触れない。
// 片付ければ、次の番号で作れる。
func TestCreateProjectRefusesLeftoverDir(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}

	old := filepath.Join(s.WS.UploadSourceDir(1, 3), "app.py")
	if err := os.MkdirAll(filepath.Dir(old), workspace.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), workspace.FilePerm); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"new"}`), auth...)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "project_dir_exists") {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if _, total, err := s.Store.ListProjects(context.Background(), store.DefaultOrganizationID, 0, 10); err != nil || total != 0 {
		t.Fatalf("プロジェクトが残った: total = %d, err = %v", total, err)
	}
	if b, err := os.ReadFile(old); err != nil || string(b) != "old" { //nolint:gosec // G304: テストが一時ディレクトリに作ったファイル
		t.Fatalf("残っていたファイルが変わった: %q, %v", b, err)
	}

	if err := os.RemoveAll(s.WS.ProjectDir(1)); err != nil {
		t.Fatal(err)
	}
	w = do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"new"}`), auth...)
	if w.Code != http.StatusCreated {
		t.Fatalf("片付けたあと: status = %d, body = %s", w.Code, w.Body)
	}
	var p struct{ ID int64 }
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.ID == 1 {
		t.Fatalf("id = %d, err = %v（番号は使い回さない）", p.ID, err)
	}
	if _, err := os.Stat(s.WS.SourceDir(p.ID)); err != nil {
		t.Fatal(err)
	}
}
