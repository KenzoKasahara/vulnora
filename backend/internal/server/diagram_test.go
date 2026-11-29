package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/diagram"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #37: 構成図の用意（リポジトリの図、アップロード、作成）、ダウンロード、削除。
func TestDiagramAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	jsonAuth := append([]reqOpt{withJSON()}, auth...)
	for _, name := range []string{"p1", "p2"} {
		if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"`+name+`"}`), jsonAuth...); w.Code != http.StatusCreated {
			t.Fatalf("create project: %d %s", w.Code, w.Body)
		}
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		return do(t, h, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(body), jsonAuth...)
	}
	upload := func(name, content string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return do(t, h, http.MethodPost, "/api/projects/1/diagram/upload", &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
	}
	decode := func(w *httptest.ResponseRecorder) store.Diagram {
		t.Helper()
		var d store.Diagram
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body)
		}
		return d
	}

	// まだ無い。
	if w := do(t, h, http.MethodGet, "/api/projects/1/diagram", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いときの取得: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/diagram/download", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いときのダウンロード: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/diagram", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いときの削除: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/9/diagram", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いプロジェクト: %d", w.Code)
	}
	// 取り込んだものが無いと、作成できず、候補も無い。
	if w := post(`{"source":"generate"}`); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("ソースなしの作成: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/diagram/candidates", nil, auth...); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("ソースなしの候補: %d %s", w.Code, w.Body)
	}

	// 入力値の検証。
	for name, body := range map[string]string{
		"source が不明":     `{"source":"other"}`,
		"source なし":      `{}`,
		"key の長さが不正":     `{"source":"repo","key":"abc"}`,
		"generate に key": `{"source":"generate","key":"0123456789abcdef0123456789abcdef"}`,
		"知らない項目（パスは受け取らない）": `{"source":"repo","path":"../../etc/passwd"}`,
	} {
		if w := post(body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := post(`{"source":"repo","key":"0123456789abcdef0123456789abcdef"}`); w.Code != http.StatusNotFound {
		t.Fatalf("無い候補: %d %s", w.Code, w.Body)
	}

	// ソースだけのリポジトリ: 推定で作成し、注意書きを付ける。
	src := s.WS.UploadSourceDir(1, 1)
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"dependencies":{"express":"4.0.0","pg":"8.0.0"}}`)
	w := post(`{"source":"generate"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("ソースからの作成: %d %s", w.Code, w.Body)
	}
	d := decode(w)
	if d.Origin != store.DiagramOriginSource || !d.Inferred || !strings.Contains(d.Mermaid, "PostgreSQL") {
		t.Fatalf("ソースからの図: %+v", d)
	}
	w = do(t, h, http.MethodGet, "/api/projects/1/diagram/download", nil, auth...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "> 注意: "+diagram.InferredNote) {
		t.Fatalf("推定の図のダウンロードに注意書きが無い: %d %s", w.Code, w.Body)
	}

	// IaC を足すと、IaC から作成し、注意書きは付かない。前の図は置き換わる。
	write("docker-compose.yml", "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n    depends_on:\n      - db\n  db:\n    image: postgres:16\n")
	w = post(`{"source":"generate"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("IaC からの作成: %d %s", w.Code, w.Body)
	}
	d = decode(w)
	if d.Origin != store.DiagramOriginIaC || d.Inferred || !strings.Contains(d.Mermaid, "postgres:16") {
		t.Fatalf("IaC からの図: %+v", d)
	}

	// リポジトリにある図を候補から選ぶ。
	write("docs/architecture.md", "# 構成\n\n```mermaid\nflowchart TD\n  lb --> app\n```\n")
	w = do(t, h, http.MethodGet, "/api/projects/1/diagram/candidates", nil, auth...)
	var list struct {
		Items []diagram.Candidate `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Items) != 1 || list.Items[0].Path != "u1/docs/architecture.md" {
		t.Fatalf("候補: %v %s", err, w.Body)
	}
	w = post(`{"source":"repo","key":"` + list.Items[0].Key + `"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("候補から選ぶ: %d %s", w.Code, w.Body)
	}
	d = decode(w)
	if d.Origin != store.DiagramOriginRepo || d.Inferred || d.SourcePath != "u1/docs/architecture.md" || d.Mermaid != "flowchart TD\n  lb --> app" {
		t.Fatalf("リポジトリの図: %+v", d)
	}

	// アップロード。拡張子と内容を確かめる。
	uploads := []struct {
		name, file, content string
		want                int
	}{
		{"画像", "arch.png", "\x89PNG", http.StatusBadRequest},
		{"SVG", "arch.svg", "<svg></svg>", http.StatusBadRequest},
		{"中身が Mermaid でない", "arch.mmd", "<script>alert(1)</script>", http.StatusBadRequest},
		{"Mermaid の無い Markdown", "arch.md", "# 構成\n", http.StatusBadRequest},
		{"大きすぎる", "arch.mmd", "flowchart LR\n" + strings.Repeat("a --> b\n", diagram.MaxUploadBytes/8+1), http.StatusBadRequest},
		{".mmd", "arch.mmd", "flowchart LR\n  user --> web\n", http.StatusOK},
	}
	for _, tt := range uploads {
		if w := upload(tt.file, tt.content); w.Code != tt.want {
			t.Fatalf("アップロード（%s）: %d %s", tt.name, w.Code, w.Body)
		}
	}
	w = do(t, h, http.MethodGet, "/api/projects/1/diagram", nil, auth...)
	d = decode(w)
	if w.Code != http.StatusOK || d.Origin != store.DiagramOriginUpload || d.Mermaid != "flowchart LR\n  user --> web" || d.SourcePath != "" {
		t.Fatalf("アップロードした図: %d %+v", w.Code, d)
	}

	// ダウンロード。ファイル名はサーバーが決める。
	w = do(t, h, http.MethodGet, "/api/projects/1/diagram/download", nil, auth...)
	if w.Code != http.StatusOK || w.Header().Get("Content-Disposition") != `attachment; filename="vulnora-diagram-p1.md"` ||
		w.Header().Get("Content-Type") != "text/markdown; charset=utf-8" ||
		!strings.Contains(w.Body.String(), "```mermaid\nflowchart LR\n  user --> web\n```") || strings.Contains(w.Body.String(), "注意") {
		t.Fatalf("ダウンロード: %d %v %s", w.Code, w.Header(), w.Body)
	}

	// アプリは利用者のリポジトリ（取り込んだソース）に書き込まない。
	entries, err := os.ReadDir(src)
	if err != nil || len(entries) != 3 {
		t.Fatalf("ソースのファイルが増減した: %v %v", entries, err)
	}

	// 別のプロジェクトには影響しない。
	if w := do(t, h, http.MethodGet, "/api/projects/2/diagram", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("別のプロジェクト: %d", w.Code)
	}

	// 監査ログには入手元だけを残し、図の中身やパスは残さない。
	db := rawDB(t, s)
	rows, err := db.QueryContext(ctx, `SELECT action, detail FROM audit_logs WHERE action LIKE 'diagram.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var logs []string
	for rows.Next() {
		var action, detail string
		if err := rows.Scan(&action, &detail); err != nil {
			t.Fatal(err)
		}
		logs = append(logs, action+" "+detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantLogs := "diagram.save origin=source|diagram.export |diagram.save origin=iac|diagram.save origin=repo|diagram.save origin=upload|diagram.export "
	if got := strings.Join(logs, "|"); got != wantLogs {
		t.Fatalf("監査ログ = %q", got)
	}

	// 削除。
	if w := do(t, h, http.MethodDelete, "/api/projects/1/diagram", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("削除: %d %s", w.Code, w.Body)
	}
	if _, err := s.Store.GetDiagram(ctx, 1); err == nil {
		t.Fatal("削除後も残っている")
	}

	// プロジェクトを削除すると構成図も消える。
	if w := upload("arch.mmd", "graph TD\n a --> b\n"); w.Code != http.StatusOK {
		t.Fatalf("再アップロード: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("プロジェクトの削除: %d %s", w.Code, w.Body)
	}
	if _, err := s.Store.GetDiagram(ctx, 1); err == nil {
		t.Fatal("プロジェクト削除後も構成図が残っている")
	}
}

// 構成図の API も、認証と Origin の検証を通る（ミドルウェアの対象から漏れていないこと）。
func TestDiagramAPIAuth(t *testing.T) {
	h := newTestServer(t).Handler()
	if w := do(t, h, http.MethodGet, "/api/projects/1/diagram", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("トークンなし: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(`{"source":"generate"}`), withCookie(testToken), withOrigin("http://evil.example"), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/diagram/upload", strings.NewReader("x"), withCookie(testToken)); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なし: %d", w.Code)
	}
}
