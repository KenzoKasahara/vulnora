package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #406: 構成図の候補の探索は、プロセス全体で同時に1つ。実行中に来た要求は 409 で断る。
// 持っている結果を返すときはロックを取らない。要求が取り消されたら、応答を書かず、結果も持たない。
func TestDiagramCandidatesBusyAndCanceled(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p1"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body)
	}
	p := filepath.Join(s.WS.UploadSourceDir(1, 1), "README.md")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(mermaidDoc("app")), 0o600); err != nil {
		t.Fatal(err)
	}
	send := func(ctx context.Context, method, target string, body io.Reader) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, target, body)
		r.Host = testHost
		for _, o := range append(auth, withJSON()) {
			o(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	list := func(ctx context.Context) *httptest.ResponseRecorder {
		return send(ctx, http.MethodGet, "/api/projects/1/diagram/candidates", nil)
	}
	choose := func(ctx context.Context) *httptest.ResponseRecorder {
		return send(ctx, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(`{"source":"repo","key":"0123456789abcdef0123456789abcdef"}`))
	}

	// ほかの探索が実行中なら、一覧も、候補を選ぶ保存も断る。
	s.candidatesMu.Lock()
	for name, w := range map[string]*httptest.ResponseRecorder{"一覧": list(t.Context()), "選ぶ": choose(t.Context())} {
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "candidates_busy") {
			s.candidatesMu.Unlock()
			t.Fatalf("%s: 実行中なのに断らない: %d %s", name, w.Code, w.Body)
		}
	}
	s.candidatesMu.Unlock()

	// 取り消されたら、応答を書かず、結果も持たない。
	for name, w := range map[string]*httptest.ResponseRecorder{"一覧": list(errOnlyCanceled{t.Context()}), "選ぶ": choose(errOnlyCanceled{t.Context()})} {
		if w.Body.Len() != 0 {
			t.Fatalf("%s: 取り消された要求に応答を書いた: %d %s", name, w.Code, w.Body)
		}
	}
	if s.candidates.ok {
		t.Fatal("取り消された探索の結果を持った")
	}

	// 探したあとは、ロックが外れている。持っている結果は、ほかの探索の実行中でも返す。
	if w := list(t.Context()); w.Code != http.StatusOK {
		t.Fatalf("一覧: %d %s", w.Code, w.Body)
	}
	if !s.candidatesMu.TryLock() {
		t.Fatal("探したあとにロックが残っている")
	}
	w := list(t.Context())
	s.candidatesMu.Unlock()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "flowchart") {
		t.Fatalf("持っている結果を返さない: %d %s", w.Code, w.Body)
	}
}
