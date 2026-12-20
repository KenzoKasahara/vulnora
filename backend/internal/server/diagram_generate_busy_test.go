package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #404: 構成図の自動生成は、プロセス全体で同時に1つ。実行中に来た要求は待たせずに 409 で断る。
// 要求を送った側が接続を切ったら打ち切り、図を保存しない。
func TestDiagramGenerateBusyAndCanceled(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p1"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body)
	}
	p := filepath.Join(s.WS.UploadSourceDir(1, 1), "docker-compose.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("services:\n  web:\n    image: nginx:1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	post := func(ctx context.Context) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(`{"source":"generate"}`))
		r.Host = testHost
		for _, o := range append(auth, withJSON()) {
			o(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// ほかの生成が実行中なら断る。図は保存しない。
	s.generateMu.Lock()
	w := post(t.Context())
	s.generateMu.Unlock()
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "generate_busy") {
		t.Fatalf("実行中なのに断らない: %d %s", w.Code, w.Body)
	}
	if _, err := s.Store.GetDiagram(t.Context(), 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("断った要求で図を保存した: %v", err)
	}

	// 接続が切れていたら打ち切り、図を保存せず、応答も書かない。
	// 取り消した context をそのまま渡すと、生成の前（プロジェクトを DB で確かめるところ）で失敗しうるので、
	// Err だけが取り消しを返す context で、生成の段階の取り消しを試す。
	if w := post(errOnlyCanceled{t.Context()}); w.Body.Len() != 0 {
		t.Fatalf("取り消された要求に応答を書いた: %d %s", w.Code, w.Body)
	}
	if _, err := s.Store.GetDiagram(t.Context(), 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("取り消された要求で図を保存した: %v", err)
	}

	// 終わったあとは、ロックが外れていて生成できる。
	if w := post(t.Context()); w.Code != http.StatusOK {
		t.Fatalf("生成できない: %d %s", w.Code, w.Body)
	}
	if !s.generateMu.TryLock() {
		t.Fatal("生成のあとにロックが残っている")
	}
	s.generateMu.Unlock()
}

// errOnlyCanceled は、Err だけが context.Canceled を返す context。Done は閉じないので、DB の呼び出しは止まらない。
type errOnlyCanceled struct{ context.Context }

func (errOnlyCanceled) Err() error { return context.Canceled }
