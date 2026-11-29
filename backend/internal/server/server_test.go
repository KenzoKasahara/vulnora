package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
	"github.com/KenzoKasahara/vulnora/backend/internal/upload"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

const (
	testPort  = 8765
	testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testUser  = "tester@example.com"
	testHost  = "127.0.0.1:8765"
	testOrig  = "http://127.0.0.1:8765"
)

// newTestServer は、管理者（testUser）が1人いるサーバーを返す。testToken を、その利用者のセッションと API トークンの値にしてある。
func newTestServer(t *testing.T) *Server {
	t.Helper()
	s := newBareTestServer(t)
	addTestUser(t, s, store.DefaultOrganizationID, testUser, store.RoleAdmin, testToken)
	return s
}

// newBareTestServer は、利用者がまだ1人もいないサーバーを返す（最初のアカウントを作る前の状態）。
func newBareTestServer(t *testing.T) *Server {
	t.Helper()
	ctx := context.Background()
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc, err := scan.NewScanner(st, ws, "docker", log)
	if err != nil {
		t.Fatal(err)
	}
	an, err := ai.NewAnalyzer(ctx, st, ws, false, log)
	if err != nil {
		t.Fatal(err)
	}
	// テストは外に通信しない。手元の Ollama に問い合わせないよう、クラウドモデルは名前だけで判定する（Issue #131）。
	an.IsRemoteModel = nil
	return &Server{Store: st, WS: ws, Scanner: sc, Analyzer: an, Ingester: upload.NewIngester(st, ws),
		Setup: auth.NewSetupCodes(ws.SetupCodePath(), time.Minute), SecretKey: []byte("0123456789abcdef0123456789abcdef"),
		Throttle: auth.NewThrottle(), Port: testPort, Log: log}
}

// addTestUser は利用者を作り、token を値とするセッション（withCookie）と API トークン（withBearer）を持たせる。
// パスワードのハッシュは計算に時間がかかるので、ログインを試さないテストでは、合わない文字列を入れておく。
func addTestUser(t *testing.T, s *Server, orgID int64, username, role, token string) store.User {
	t.Helper()
	ctx := context.Background()
	u, err := s.Store.CreateUser(ctx, orgID, username, "!", role, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateSession(ctx, u.ID, auth.HashToken(token), time.Now().Add(SessionMaxAge)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateAPIToken(ctx, u.ID, "test", auth.HashToken(token), nil); err != nil {
		t.Fatal(err)
	}
	return u
}

type reqOpt func(*http.Request)

func withCookie(v string) reqOpt {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: CookieName, Value: v}) } //nolint:gosec // G124: テストのリクエストに付ける Cookie
}
func withBearer(v string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+v) }
}
func withHost(h string) reqOpt   { return func(r *http.Request) { r.Host = h } }
func withOrigin(o string) reqOpt { return func(r *http.Request) { r.Header.Set("Origin", o) } }
func withJSON() reqOpt {
	return func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }
}

func do(t *testing.T, h http.Handler, method, target string, body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, target, body)
	r.Host = testHost
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuthHostOrigin(t *testing.T) {
	h := newTestServer(t).Handler()
	body := func() io.Reader { return strings.NewReader(`{"name":"p"}`) }
	tests := []struct {
		name   string
		method string
		body   func() io.Reader
		opts   []reqOpt
		want   int
	}{
		{"トークンなしは拒否", http.MethodGet, nil, nil, http.StatusUnauthorized},
		{"誤ったCookieは拒否", http.MethodGet, nil, []reqOpt{withCookie("wrong")}, http.StatusUnauthorized},
		{"誤ったBearerは拒否", http.MethodGet, nil, []reqOpt{withBearer("wrong")}, http.StatusUnauthorized},
		{"正しいCookieでGET", http.MethodGet, nil, []reqOpt{withCookie(testToken)}, http.StatusOK},
		{"正しいBearerでGET", http.MethodGet, nil, []reqOpt{withBearer(testToken)}, http.StatusOK},
		{"localhostのHostは許可", http.MethodGet, nil, []reqOpt{withCookie(testToken), withHost("localhost:8765")}, http.StatusOK},
		{"別のHostは拒否（DNSリバインディング）", http.MethodGet, nil, []reqOpt{withCookie(testToken), withHost("evil.example:8765")}, http.StatusMisdirectedRequest},
		{"ポート違いのHostは拒否", http.MethodGet, nil, []reqOpt{withCookie(testToken), withHost("127.0.0.1:9999")}, http.StatusMisdirectedRequest},
		{"Cookieで同一OriginのPOSTは許可", http.MethodPost, body, []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}, http.StatusCreated},
		{"Cookieで別OriginのPOSTは拒否", http.MethodPost, body, []reqOpt{withCookie(testToken), withOrigin("http://evil.example"), withJSON()}, http.StatusForbidden},
		{"CookieでOriginなしのPOSTは拒否", http.MethodPost, body, []reqOpt{withCookie(testToken), withJSON()}, http.StatusForbidden},
		{"BearerでOriginなしのPOSTは許可（CLI）", http.MethodPost, body, []reqOpt{withBearer(testToken), withJSON()}, http.StatusCreated},
		{"Bearerでも別OriginのPOSTは拒否", http.MethodPost, body, []reqOpt{withBearer(testToken), withOrigin("http://evil.example"), withJSON()}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b io.Reader
			if tt.body != nil {
				b = tt.body()
			}
			w := do(t, h, tt.method, "/api/projects", b, tt.opts...)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body.String())
			}
			if v := w.Header().Get("Access-Control-Allow-Origin"); v != "" {
				t.Fatalf("CORS ヘッダーを返してはいけない: %q", v)
			}
			if w.Header().Get("Content-Security-Policy") == "" {
				t.Fatal("CSP ヘッダーがない")
			}
		})
	}
}

func TestProjectUploadFlow(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}

	w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"  demo  "}`), append(auth, withJSON())...)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var p store.Project
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	if p.Name != "demo" {
		t.Fatalf("name = %q", p.Name)
	}

	// スキャン対象が無いとスキャンできない
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusBadRequest {
		t.Fatalf("scan without source: %d", w.Code)
	}

	upload := func(name, content string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return do(t, h, http.MethodPost, "/api/projects/1/uploads", &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
	}
	if w := upload("app.exe", "x"); w.Code != http.StatusBadRequest {
		t.Fatalf("拒否すべき拡張子: %d", w.Code)
	}
	if w := upload("fake.zip", "not a zip"); w.Code != http.StatusBadRequest {
		t.Fatalf("内容が ZIP でない: %d", w.Code)
	}
	if w := upload("app.py", "print('hi')\n"); w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}

	w = do(t, h, http.MethodGet, "/api/projects/1/uploads", nil, auth...)
	if !strings.Contains(w.Body.String(), `"originalName":"app.py"`) || strings.Contains(w.Body.String(), "storedName") {
		t.Fatalf("uploads list: %s", w.Body)
	}

	// スキャンを受け付ける（ワーカーは動かさない）
	w = do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...)
	if w.Code != http.StatusAccepted {
		t.Fatalf("scan: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("二重のスキャン: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, auth...); w.Code != http.StatusConflict {
		t.Fatalf("スキャン中の削除: %d", w.Code)
	}
	for _, q := range []string{"priority=4", "priority=-1", "priority=x", "priority=0,", "priority=0,4", "category=sast,web", "category=,", "status=open,done"} {
		if w := do(t, h, http.MethodGet, "/api/scans/1/findings?"+q, nil, auth...); w.Code != http.StatusBadRequest {
			t.Fatalf("不正な値 %s: %d", q, w.Code)
		}
	}
	for _, q := range []string{"priority=0", "priority=0,1,1", "category=sast,secrets", "status=open,in_progress&priority=0,3"} {
		if w := do(t, h, http.MethodGet, "/api/scans/1/findings?"+q, nil, auth...); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body)
		}
	}
}

func TestDeleteProjectRemovesFiles(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p"}`), append(auth, withJSON())...)
	if _, err := s.Ingester.Ingest(context.Background(), 1, "a.py", strings.NewReader("x=1\n")); err != nil {
		t.Fatal(err)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(s.WS.ProjectDir(1)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("プロジェクトのディレクトリが残っている: %v", err)
	}
	if w := do(t, h, http.MethodGet, "/api/projects/1", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", w.Code)
	}
}

// rawDB は、サーバーと同じ DB を直接開く（監査ログや DB に残った値を確かめるため）。
func rawDB(t *testing.T, s *Server) *sql.DB {
	t.Helper()
	return storetest.RawDB(t, s.Store)
}
