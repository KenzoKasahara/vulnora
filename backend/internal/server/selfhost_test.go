package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// ②セルフホスト（Issue #88）。公開の URL の Host と Origin だけを受け付け、Cookie に Secure を付け、ヘルスチェックを出す。

const (
	selfHost   = "vulnora.example.com"
	selfOrigin = "https://vulnora.example.com"
)

func newSelfHostServer(t *testing.T) *Server {
	t.Helper()
	s := newTestServer(t)
	s.PublicURL = &url.URL{Scheme: "https", Host: selfHost}
	return s
}

func TestSelfHostHostOrigin(t *testing.T) {
	h := newSelfHostServer(t).Handler()
	body := func() io.Reader { return strings.NewReader(`{"name":"p"}`) }
	tests := []struct {
		name   string
		method string
		body   func() io.Reader
		opts   []reqOpt
		want   int
	}{
		{"公開の Host で GET", http.MethodGet, nil, []reqOpt{withHost(selfHost), withCookie(testToken)}, http.StatusOK},
		{"Host の大文字は同じに扱う", http.MethodGet, nil, []reqOpt{withHost("Vulnora.Example.COM"), withCookie(testToken)}, http.StatusOK},
		{"127.0.0.1 の Host は拒否（②は公開の名前だけ）", http.MethodGet, nil, []reqOpt{withHost(testHost), withCookie(testToken)}, http.StatusMisdirectedRequest},
		{"localhost の Host は拒否", http.MethodGet, nil, []reqOpt{withHost("localhost:8765"), withCookie(testToken)}, http.StatusMisdirectedRequest},
		{"別の Host は拒否（DNS リバインディング）", http.MethodGet, nil, []reqOpt{withHost("evil.example"), withCookie(testToken)}, http.StatusMisdirectedRequest},
		{"ポート付きの Host は拒否（公開の URL にポートが無い）", http.MethodGet, nil, []reqOpt{withHost(selfHost + ":443"), withCookie(testToken)}, http.StatusMisdirectedRequest},
		{"公開の Origin の POST は許可", http.MethodPost, body, []reqOpt{withHost(selfHost), withCookie(testToken), withOrigin(selfOrigin), withJSON()}, http.StatusCreated},
		{"http の Origin は拒否", http.MethodPost, body, []reqOpt{withHost(selfHost), withCookie(testToken), withOrigin("http://" + selfHost), withJSON()}, http.StatusForbidden},
		{"①の Origin は拒否", http.MethodPost, body, []reqOpt{withHost(selfHost), withCookie(testToken), withOrigin(testOrig), withJSON()}, http.StatusForbidden},
		{"Cookie で Origin なしの POST は拒否", http.MethodPost, body, []reqOpt{withHost(selfHost), withCookie(testToken), withJSON()}, http.StatusForbidden},
		{"Bearer で Origin なしの POST は許可（CLI）", http.MethodPost, body, []reqOpt{withHost(selfHost), withBearer(testToken), withJSON()}, http.StatusCreated},
		{"ログインなしは拒否", http.MethodGet, nil, []reqOpt{withHost(selfHost)}, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b io.Reader
			if tt.body != nil {
				b = tt.body()
			}
			if w := do(t, h, tt.method, "/api/projects", b, tt.opts...); w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
		})
	}
}

// TestSelfHostPortInPublicURL は、公開の URL にポートがあるときは、ポート付きの Host と Origin を受け付けることを確かめる。
func TestSelfHostPortInPublicURL(t *testing.T) {
	s := newTestServer(t)
	s.PublicURL = &url.URL{Scheme: "https", Host: selfHost + ":8443"}
	h := s.Handler()
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withHost(selfHost+":8443"), withCookie(testToken)); w.Code != http.StatusOK {
		t.Fatalf("ポート付きの Host: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withHost(selfHost), withCookie(testToken)); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("ポートなしの Host: %d", w.Code)
	}
	w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p"}`),
		withHost(selfHost+":8443"), withCookie(testToken), withOrigin(selfOrigin+":8443"), withJSON())
	if w.Code != http.StatusCreated {
		t.Fatalf("ポート付きの Origin: %d", w.Code)
	}
}

func TestSessionCookieSecure(t *testing.T) {
	tests := []struct {
		name   string
		public *url.URL
		host   string
		origin string
		secure bool
	}{
		{"①は Secure なし（http://127.0.0.1 で配信）", nil, testHost, testOrig, false},
		{"②は Secure あり", &url.URL{Scheme: "https", Host: selfHost}, selfHost, selfOrigin, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newBareTestServer(t)
			s.PublicURL = tt.public
			addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo@example.com", testPassword, false)
			body := `{"username":"kenzo@example.com","password":"` + testPassword + `"}`
			w := do(t, s.Handler(), http.MethodPost, "/api/auth/login", strings.NewReader(body),
				withHost(tt.host), withOrigin(tt.origin), withJSON())
			c := sessionCookie(w)
			if w.Code != http.StatusOK || c == nil {
				t.Fatalf("login: %d %s", w.Code, w.Body)
			}
			if c.Secure != tt.secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("Secure = %v (want %v), HttpOnly = %v, SameSite = %v", c.Secure, tt.secure, c.HttpOnly, c.SameSite)
			}
		})
	}
}

func TestHealthz(t *testing.T) {
	t.Run("②はログインなし、どの Host でも ok だけを返す", func(t *testing.T) {
		h := newSelfHostServer(t).Handler()
		for _, host := range []string{selfHost, "localhost:8765", "10.0.0.5:8765"} {
			w := do(t, h, http.MethodGet, "/healthz", nil, withHost(host))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: status = %d", host, w.Code)
			}
			var got map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got["status"] != "ok" {
				t.Fatalf("%s: body = %s（status 以外を返さない）", host, w.Body)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", w.Header().Get("Cache-Control"))
			}
		}
	})
	t.Run("②で GET 以外はヘルスチェックにならない", func(t *testing.T) {
		h := newSelfHostServer(t).Handler()
		if w := do(t, h, http.MethodPost, "/healthz", nil, withHost("localhost:8765")); w.Code != http.StatusMisdirectedRequest {
			t.Fatalf("POST: status = %d", w.Code)
		}
	})
	t.Run("②で DB に届かなければ 503", func(t *testing.T) {
		s := newSelfHostServer(t)
		h := s.Handler()
		if err := s.Store.Close(); err != nil {
			t.Fatal(err)
		}
		if w := do(t, h, http.MethodGet, "/healthz", nil, withHost(selfHost)); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d", w.Code)
		}
	})
	t.Run("①には無い（全 API でログイン必須のまま）", func(t *testing.T) {
		h := newTestServer(t).Handler()
		w := do(t, h, http.MethodGet, "/healthz", nil)
		if strings.Contains(w.Body.String(), `"status":"ok"`) {
			t.Fatalf("①でヘルスチェックが応答した: %s", w.Body)
		}
	})
}
