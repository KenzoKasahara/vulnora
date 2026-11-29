package cli

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func portOf(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

// API トークンをほかへ送らない: 環境変数のプロキシを使わず、リダイレクトに進まず、接続先は 127.0.0.1 に固定する。
func TestClientDoesNotLeakToken(t *testing.T) {
	c := New(8765, "t")
	if c.baseURL != "http://127.0.0.1:8765" {
		t.Fatalf("baseURL = %s", c.baseURL)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("環境変数のプロキシを使う設定になっている: %+v", c.http.Transport)
	}

	var leaked bool
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = leaked || r.Header.Get("Authorization") != ""
	}))
	defer other.Close()
	var gotAuth, gotOrigin, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotOrigin, gotCookie = r.Header.Get("Authorization"), r.Header.Get("Origin"), r.Header.Get("Cookie")
		if r.URL.Path == "/api/projects" {
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"id":1,"status":"queued"}`))
	}))
	defer srv.Close()

	c = New(portOf(t, srv), "secret-token")
	if _, _, err := c.Projects(context.Background()); err == nil {
		t.Fatal("リダイレクトをエラーにしていない")
	}
	if leaked {
		t.Fatal("リダイレクト先にトークンを送った")
	}
	// 認証は Authorization ヘッダーだけ。Cookie も Origin も付けない。
	if _, err := c.Scan(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-token" || gotOrigin != "" || gotCookie != "" {
		t.Fatalf("Authorization = %q, Origin = %q, Cookie = %q", gotAuth, gotOrigin, gotCookie)
	}
}

// サーバーのエラーは、利用者向けのメッセージをそのまま使う。形が違う応答でも落ちない。
func TestAPIErrorMessage(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"メッセージあり":  {http.StatusConflict, `{"error":{"code":"scan_active","message":"このプロジェクトのスキャンは実行中です","requestId":"x"}}`, "このプロジェクトのスキャンは実行中です"},
		"JSON でない": {http.StatusBadGateway, `<html>bad gateway</html>`, "HTTP 502"},
		"空の応答":     {http.StatusInternalServerError, ``, "HTTP 500"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			_, err := New(portOf(t, srv), "t").Scan(context.Background(), 1)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	for status, want := range map[string]int{
		statusSucceeded: ExitOK, statusPartial: ExitPartial, statusFailed: ExitFailed, statusQueued: ExitOK, statusRunning: ExitOK,
	} {
		if got := exitCode(Scan{Status: status}); got != want {
			t.Errorf("exitCode(%s) = %d, want %d", status, got, want)
		}
	}
}

// TestNewURL は、②セルフホストで公開の URL（https）に接続するとき（Issue #88）も、プロキシとリダイレクトを使わず、
// Authorization ヘッダーだけで認証することを確かめる。
func TestNewURL(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		if r.URL.Path == "/api/projects" {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"id":1,"status":"queued"}`))
	}))
	defer srv.Close()

	c := NewURL(srv.URL+"/", "secret-token")
	if c.baseURL != srv.URL {
		t.Fatalf("末尾の / を落としていない: %s", c.baseURL)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("環境変数のプロキシを使う設定になっている: %+v", c.http.Transport)
	}
	// テストのサーバーの証明書だけを信頼させる。
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	if _, err := c.Scan(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/scans/1" || gotAuth != "Bearer secret-token" {
		t.Fatalf("path = %q, Authorization = %q", gotPath, gotAuth)
	}
	if _, _, err := c.Projects(context.Background()); err == nil {
		t.Fatal("リダイレクトをエラーにしていない")
	}
}
