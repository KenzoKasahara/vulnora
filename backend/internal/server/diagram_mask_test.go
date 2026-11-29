package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// fakeDiagramToken は形式だけを合わせた無効な値。
const fakeDiagramToken = "ghp_" + "000000000000000000000000000000000000"

// アップロードした図とリポジトリの図も、保存する前に認証情報らしい値を伏せる（Issue #179）。
func TestDiagramSaveMasksSecrets(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	jsonAuth := append([]reqOpt{withJSON()}, auth...)
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p1"}`), jsonAuth...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body)
	}
	saved := func(t *testing.T, w *httptest.ResponseRecorder) store.Diagram {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("保存: %d %s", w.Code, w.Body)
		}
		var d store.Diagram
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(d.Mermaid, fakeDiagramToken) || strings.Contains(d.Mermaid, "not-a-real") {
			t.Fatalf("値が残っている:\n%s", d.Mermaid)
		}
		// DB に残ったものも伏せてある。
		got, err := s.Store.GetDiagram(t.Context(), 1)
		if err != nil || got.Mermaid != d.Mermaid {
			t.Fatalf("DB: %v\n%s", err, got.Mermaid)
		}
		return d
	}
	const diagramText = "flowchart LR\n  a[\"api " + fakeDiagramToken + "\"] --> b[db password=not-a-real-password-1234]"

	t.Run("アップロード", func(t *testing.T) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "arch.mmd")
		_, _ = fw.Write([]byte(diagramText))
		_ = mw.Close()
		w := do(t, h, http.MethodPost, "/api/projects/1/diagram/upload", &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
		d := saved(t, w)
		// 伏せた箇所に角かっこを入れず、部品の記法を壊さない。
		if !strings.Contains(d.Mermaid, "b[db password=MASKED]") {
			t.Fatalf("伏せ方:\n%s", d.Mermaid)
		}
	})

	t.Run("リポジトリの図", func(t *testing.T) {
		p := filepath.Join(s.WS.UploadSourceDir(1, 1), "docs", "arch.mmd")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(diagramText), 0o600); err != nil {
			t.Fatal(err)
		}
		w := do(t, h, http.MethodGet, "/api/projects/1/diagram/candidates", nil, auth...)
		var res struct {
			Items []struct {
				Key string `json:"key"`
			} `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || len(res.Items) == 0 {
			t.Fatalf("候補: %d %s", w.Code, w.Body)
		}
		// 選ぶ前の候補の一覧にも、値を出さない（Issue #183）。
		if body := w.Body.String(); strings.Contains(body, fakeDiagramToken) || strings.Contains(body, "not-a-real") || !strings.Contains(body, "MASKED") {
			t.Fatalf("候補の一覧に値が残っている: %s", body)
		}
		w = do(t, h, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(`{"source":"repo","key":"`+res.Items[0].Key+`"}`), jsonAuth...)
		saved(t, w)
	})
}
