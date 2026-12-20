package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyIdentity
)

// requestIDFrom はリクエストIDを返す。
func requestIDFrom(ctx context.Context) string {
	v, _ := ctx.Value(keyRequestID).(string)
	return v
}

// withRequestID はリクエストIDを付け、アクセスログを出す。クエリ文字列はログに出さない（最初のアカウント用のコードを含むため）。
func withRequestID(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-Id", id)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), keyRequestID, id)))
		log.Info("request", "requestId", id, "method", r.Method, "path", r.URL.Path, "status", sw.status, "durationMs", time.Since(start).Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap は、http.ResponseController が元の ResponseWriter に届くようにする（読み込みの上限を変えるため。Issue #362）。
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// securityHeaders は全レスポンスに付けるヘッダー。
// CSP でインラインスクリプトと外部オリジンの読み込みを禁止する（要件定義書 v3「CORS・CSRF対策」）。CORS のヘッダーは付けない。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// allowedHosts は Host ヘッダーとして受け付ける値と、状態を変えるリクエストで受け付ける Origin。
// DNS リバインディングと CSRF の対策（要件定義書 v4「CORS・CSRF対策」）。
// ①は 127.0.0.1:{port} と localhost:{port}。②（public が nil でない）は、公開の URL のホストだけ（Issue #88）。
func allowedHosts(port int, public *url.URL) (hosts, origins map[string]bool) {
	if public != nil {
		return map[string]bool{public.Host: true}, map[string]bool{public.Scheme + "://" + public.Host: true}
	}
	p := strconv.Itoa(port)
	hosts = map[string]bool{
		net.JoinHostPort("127.0.0.1", p): true,
		net.JoinHostPort("localhost", p): true,
	}
	origins = map[string]bool{
		"http://127.0.0.1:" + p: true,
		"http://localhost:" + p: true,
	}
	return hosts, origins
}

// hostCheck は Host ヘッダーが hosts に無いリクエストを拒否する。
func hostCheck(hosts map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hosts[strings.ToLower(r.Host)] {
			writeError(w, r, http.StatusMisdirectedRequest, "invalid_host", "Host ヘッダーが不正です")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originCheck は状態を変えるリクエストで Origin が origins に無ければ拒否する（要件定義書 v4「CORS・CSRF対策」）。
// Origin が無いリクエストは、Cookie を使わない Authorization ヘッダーの認証（CLI）に限って受け付ける。
// ログインと最初のアカウントの作成（認証の前の要求）も、Origin が自身と一致しなければ拒否する。
func originCheck(origins map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		id, _ := identityFrom(r.Context())
		if (origin == "" && !id.ViaToken) || (origin != "" && !origins[strings.ToLower(origin)]) {
			writeError(w, r, http.StatusForbidden, "invalid_origin", "Origin が不正です")
			return
		}
		next.ServeHTTP(w, r)
	})
}
