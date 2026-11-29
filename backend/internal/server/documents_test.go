package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/document"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #60: 文書の登録、一覧、閲覧、削除。
func TestDocumentsAPI(t *testing.T) {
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
	upload := func(project, field, name, content string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile(field, name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return do(t, h, http.MethodPost, "/api/projects/"+project+"/documents", &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
	}
	decode := func(w *httptest.ResponseRecorder) store.Document {
		t.Helper()
		var d store.Document
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body)
		}
		return d
	}

	// まだ無い。
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents", nil, auth...); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("無いときの一覧: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いときの取得: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/documents/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いときの削除: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/9/documents", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いプロジェクト: %d", w.Code)
	}
	if w := upload("9", "file", "spec.md", "x"); w.Code != http.StatusNotFound {
		t.Fatalf("無いプロジェクトへの登録: %d", w.Code)
	}
	for _, target := range []string{"/api/projects/1/documents/0", "/api/projects/1/documents/abc", "/api/projects/1/documents/-1"} {
		if w := do(t, h, http.MethodGet, target, nil, auth...); w.Code != http.StatusBadRequest {
			t.Errorf("不正な ID（%s）: %d", target, w.Code)
		}
	}

	// 登録できないもの。拡張子と内容を確かめる。
	rejects := []struct {
		name, field, file, content string
		want                       int
	}{
		{"PDF", "file", "spec.pdf", "%PDF-1.7", http.StatusBadRequest},
		{"画像", "file", "arch.png", "\x89PNG", http.StatusBadRequest},
		{"拡張子だけ偽ったバイナリ", "file", "spec.md", "\x00\x01\x02", http.StatusBadRequest},
		{"空", "file", "spec.md", "", http.StatusBadRequest},
		{"大きすぎる", "file", "spec.txt", strings.Repeat("a", document.MaxUploadBytes+1), http.StatusBadRequest},
		{"file フィールドが無い", "other", "spec.md", "x", http.StatusBadRequest},
	}
	for _, tt := range rejects {
		if w := upload("1", tt.field, tt.file, tt.content); w.Code != tt.want {
			t.Fatalf("登録（%s）: %d %s", tt.name, w.Code, w.Body)
		}
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/documents", strings.NewReader(`{}`), jsonAuth...); w.Code != http.StatusBadRequest {
		t.Fatalf("multipart でない: %d", w.Code)
	}
	huge := upload("1", "file", "spec.txt", strings.Repeat("a", document.MaxUploadBytes+128<<10))
	if huge.Code != http.StatusRequestEntityTooLarge && huge.Code != http.StatusBadRequest {
		t.Fatalf("本文の上限を超える: %d", huge.Code)
	}

	// 登録。返す値に本文は含めない。ファイル名はディレクトリを除く。
	w := upload("1", "file", "../docs/spec.md", "# 仕様\r\n認証は Cookie のトークンで行う。\r\n")
	if w.Code != http.StatusCreated {
		t.Fatalf("登録: %d %s", w.Code, w.Body)
	}
	first := decode(w)
	if first.Name != "spec.md" || first.Format != "md" || first.Masked || first.Body != "" || len(first.SHA256) != 64 {
		t.Fatalf("first = %+v", first)
	}
	// 同じ内容は断る。
	if w := upload("1", "file", "copy.md", "# 仕様\n認証は Cookie のトークンで行う。\n"); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "document_exists") {
		t.Fatalf("重複: %d %s", w.Code, w.Body)
	}

	// シークレットらしい値は伏せて保存する。値はテスト用にランダム生成した無効なもの。
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + hex.EncodeToString(raw)
	w = upload("1", "file", "運用手順.txt", "デプロイ用のトークン: "+secret+"\n接続先: https://deploy:"+secret+"@example.invalid/repo\n")
	if w.Code != http.StatusCreated {
		t.Fatalf("シークレットを含む文書の登録: %d %s", w.Code, w.Body)
	}
	second := decode(w)
	if !second.Masked || second.Format != "txt" || second.Name != "運用手順.txt" {
		t.Fatalf("second = %+v", second)
	}
	w = do(t, h, http.MethodGet, "/api/projects/1/documents/2", nil, auth...)
	got := decode(w)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), secret) || !strings.Contains(got.Body, "[MASKED]") || !strings.Contains(got.Body, "https://[MASKED]@example.invalid/repo") {
		t.Fatalf("伏せていない: %d %s", w.Code, w.Body)
	}
	db := rawDB(t, s)
	var hits int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM documents WHERE body LIKE '%' || ? || '%'`, secret).Scan(&hits); err != nil || hits != 0 {
		t.Fatalf("DB にシークレットの生値が残っている: %d %v", hits, err)
	}

	// 取得は本文つきで、改行をそろえてある。HTML としては返さない。
	w = do(t, h, http.MethodGet, "/api/projects/1/documents/1", nil, auth...)
	got = decode(w)
	if w.Code != http.StatusOK || got.Body != "# 仕様\n認証は Cookie のトークンで行う。\n" || got.SizeBytes != int64(len(got.Body)) ||
		w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("取得: %d %+v %v", w.Code, got, w.Header())
	}

	// 一覧は新しい順で、本文を含めない。
	w = do(t, h, http.MethodGet, "/api/projects/1/documents", nil, auth...)
	var list struct {
		Items []store.Document `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Total != 2 || len(list.Items) != 2 || list.Items[0].ID != second.ID || strings.Contains(w.Body.String(), `"body"`) {
		t.Fatalf("一覧: %v %s", err, w.Body)
	}

	// 別のプロジェクトからは見えず、消せない。
	if w := do(t, h, http.MethodGet, "/api/projects/2/documents/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("別のプロジェクトからの取得: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/2/documents/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("別のプロジェクトからの削除: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/2/documents", nil, auth...); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("別のプロジェクトの一覧: %d %s", w.Code, w.Body)
	}

	// AI 解析に使うかの切り替え（Issue #63）。既定は使わない。
	if first.UseForAI {
		t.Fatal("既定で AI 解析に使う")
	}
	put := func(target, body string) *httptest.ResponseRecorder {
		t.Helper()
		return do(t, h, http.MethodPut, target, strings.NewReader(body), jsonAuth...)
	}
	for name, body := range map[string]string{"項目なし": `{}`, "型が違う": `{"useForAI":"yes"}`, "知らない項目": `{"useForAI":true,"body":"x"}`} {
		if w := put("/api/projects/1/documents/1", body); w.Code != http.StatusBadRequest {
			t.Errorf("切り替え（%s）: %d", name, w.Code)
		}
	}
	if w := put("/api/projects/2/documents/1", `{"useForAI":true}`); w.Code != http.StatusNotFound {
		t.Fatalf("別のプロジェクトからの切り替え: %d", w.Code)
	}
	w = put("/api/projects/1/documents/1", `{"useForAI":true}`)
	if d := decode(w); w.Code != http.StatusOK || !d.UseForAI || d.Body != "" || d.Name != "spec.md" {
		t.Fatalf("切り替え: %d %s", w.Code, w.Body)
	}
	if forAI, err := s.Store.DocumentsForAI(ctx, 1); err != nil || len(forAI) != 1 || forAI[0].ID != 1 || forAI[0].Body == "" {
		t.Fatalf("AI に使う文書: %+v %v", forAI, err)
	}
	if w := put("/api/projects/1/documents/1", `{"useForAI":false}`); w.Code != http.StatusOK || decode(w).UseForAI {
		t.Fatalf("切り替えを戻す: %d %s", w.Code, w.Body)
	}

	// 削除。
	if w := do(t, h, http.MethodDelete, "/api/projects/1/documents/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("削除: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("削除後の取得: %d", w.Code)
	}

	// 監査ログには登録と削除の事実だけを残し、ファイル名や本文は残さない。
	rows, err := db.QueryContext(ctx, `SELECT action, detail FROM audit_logs WHERE action LIKE 'document.%' ORDER BY id`)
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
	wantLogs := "document.create project=1 format=md|document.create project=1 format=txt|document.update project=1 use_for_ai=true|document.update project=1 use_for_ai=false|document.delete project=1"
	if got := strings.Join(logs, "|"); got != wantLogs {
		t.Fatalf("監査ログ = %q", got)
	}

	// プロジェクトを削除すると文書も消える。
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("プロジェクトの削除: %d %s", w.Code, w.Body)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM documents`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("プロジェクト削除後も文書が残っている: %d %v", n, err)
	}
}

// Issue #169: END の行が無い秘密鍵のブロックを含む文書を登録しても、鍵の本体を DB に残さない。
func TestDocumentsMaskUnclosedPrivateKey(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p1"}`), append([]reqOpt{withJSON()}, auth...)...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body)
	}
	// 鍵の本体は、テスト用にランダム生成した無効な値（base64 の行）。
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	keyLine := base64.StdEncoding.EncodeToString(raw)
	content := "# 鍵の置き場所\n-----BEGIN RSA PRIVATE KEY-----\n" + keyLine + "\n" + keyLine + "\n"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "key.md")
	_, _ = fw.Write([]byte(content))
	_ = mw.Close()
	w := do(t, h, http.MethodPost, "/api/projects/1/documents", &buf, append(auth, func(r *http.Request) {
		r.Header.Set("Content-Type", mw.FormDataContentType())
	})...)
	if w.Code != http.StatusCreated {
		t.Fatalf("登録: %d %s", w.Code, w.Body)
	}
	var d store.Document
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil || !d.Masked {
		t.Fatalf("伏せた印が無い: %v %s", err, w.Body)
	}
	var body string
	if err := rawDB(t, s).QueryRowContext(ctx, `SELECT body FROM documents WHERE id = ?`, d.ID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, keyLine) || strings.Contains(body, keyLine[:16]) {
		t.Fatalf("DB に鍵の本体が残っている: %q", body)
	}
	// 行の数は変えない（AI に渡すときの行番号がずれないように）。BEGIN のあとは、末尾の空の行まで伏せる（閉じていない BEGIN の扱いは検討中。変えたら期待値も直す）。
	if want := "# 鍵の置き場所\n[MASKED]\n[MASKED]\n[MASKED]\n[MASKED]"; body != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
}

// 文書の API も、認証と Origin の検証を通る（ミドルウェアの対象から漏れていないこと）。
func TestDocumentsAPIAuth(t *testing.T) {
	h := newTestServer(t).Handler()
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("トークンなしの一覧: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents/1", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("トークンなしの取得: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/documents", strings.NewReader("x"), withCookie(testToken), withOrigin("http://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin の登録: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/documents", strings.NewReader("x"), withCookie(testToken)); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なしの登録: %d", w.Code)
	}
	if w := do(t, h, http.MethodPut, "/api/projects/1/documents/1", strings.NewReader(`{"useForAI":true}`), withCookie(testToken), withOrigin("http://evil.example"), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin の切り替え: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1/documents/1", nil, withCookie(testToken), withOrigin("http://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("別 Origin の削除: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1/documents", nil, withCookie(testToken), withHost("evil.example:8765")); w.Code == http.StatusOK || w.Code == http.StatusNotFound {
		t.Fatalf("別 Host: %d", w.Code)
	}
}
