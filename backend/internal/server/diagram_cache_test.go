package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/diagram"
)

// mermaidDoc は、label へ向かう矢印を1本持つ mermaid の図を含む Markdown を返す。
func mermaidDoc(label string) string {
	return "# 構成\n\n```mermaid\nflowchart TD\n  lb --> " + label + "\n```\n"
}

// Issue #371: 構成図の候補は、スキャン対象の版が変わるまで探し直さない。
func TestDiagramCandidatesCache(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	for _, name := range []string{"p1", "p2"} {
		if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"`+name+`"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
			t.Fatalf("create project: %d %s", w.Code, w.Body)
		}
	}
	write := func(projectID, uploadID int64, rel, body string) {
		t.Helper()
		p := filepath.Join(s.WS.UploadSourceDir(projectID, uploadID), filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := func(projectID string) []diagram.Candidate {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/projects/"+projectID+"/diagram/candidates", nil, auth...)
		var res struct {
			Items []diagram.Candidate `json:"items"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("candidates: %d %s", w.Code, w.Body)
		}
		return res.Items
	}

	// 伏せる値を含む図。一覧でも、持っている結果でも伏せてある（Issue #412）。
	write(1, 1, "docs/architecture.md", mermaidDoc("app[password=not-a-real-password-1234]"))
	items := list("1")
	if len(items) != 1 || strings.Contains(items[0].Mermaid, "not-a-real-password") {
		t.Fatalf("1回目: %+v", items)
	}
	if !s.candidates.ok || len(s.candidates.items) != 1 || strings.Contains(s.candidates.items[0].Mermaid, "not-a-real-password") ||
		!strings.Contains(s.candidates.items[0].Mermaid, "MASKED") {
		t.Fatalf("持っている結果に生値が残っている: %+v", s.candidates.items)
	}

	// 同じ版のまま、展開済みのフォルダにファイルを足しても、探し直さない（アップロードは展開したあと書き換えない）。
	write(1, 1, "docs/other.md", mermaidDoc("db"))
	if items := list("1"); len(items) != 1 || strings.Contains(items[0].Mermaid, "not-a-real-password") {
		t.Fatalf("同じ版なのに探し直したか、持っている結果を伏せずに返した: %+v", items)
	}
	// 一覧を返したあとも、選んで保存できる。保存した図は、一覧に出した図と同じ。
	w := do(t, h, http.MethodPost, "/api/projects/1/diagram", strings.NewReader(`{"source":"repo","key":"`+items[0].Key+`"}`), append(auth, withJSON())...)
	if w.Code != http.StatusOK {
		t.Fatalf("候補から選ぶ: %d %s", w.Code, w.Body)
	}
	var saved struct {
		Mermaid string `json:"mermaid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.Mermaid != items[0].Mermaid {
		t.Fatalf("保存した図が一覧と違う: %v\n%s\n%s", err, saved.Mermaid, items[0].Mermaid)
	}

	// 別のプロジェクトの結果は返さない。
	if items := list("2"); len(items) != 0 {
		t.Fatalf("別のプロジェクトの候補を返した: %+v", items)
	}

	// アップロードが増えると（版が変わると）、探し直す。
	write(1, 2, "README.md", mermaidDoc("cache"))
	if items := list("1"); len(items) != 3 {
		t.Fatalf("版が変わったのに探し直さない: %d 件", len(items))
	}

	// プロジェクトを削除したら、持っている結果（顧客の図を含む）を消す。
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("delete project: %d %s", w.Code, w.Body)
	}
	if s.candidates.ok || s.candidates.items != nil {
		t.Fatal("プロジェクトを削除しても候補が残っている")
	}
}

// Issue #371: 削除のときに、持っている結果（顧客の図を含む）を消す。探しているあいだに消されたら、その結果は持たない。
func TestCandidateCacheForget(t *testing.T) {
	var c candidateCache
	items := []diagram.Candidate{{Key: "k", Mermaid: "flowchart TD\n  a --> b"}}

	_, gen, ok := c.get(1, "u1")
	if ok {
		t.Fatal("空なのに持っている")
	}
	c.put(gen, 1, "u1", items)
	got, _, ok := c.get(1, "u1")
	if !ok || len(got) != 1 {
		t.Fatalf("持っていない: %v %+v", ok, got)
	}
	// 返す写しを書き換えても、持っている結果は変わらない。
	got[0].Mermaid = "changed"
	if got, _, _ := c.get(1, "u1"); got[0].Mermaid == "changed" {
		t.Fatal("写しを返していない")
	}

	// ほかのプロジェクトの削除では消さない。
	c.forget(2)
	if _, _, ok := c.get(1, "u1"); !ok {
		t.Fatal("ほかのプロジェクトの削除で消えた")
	}
	c.forget(1)
	if _, _, ok := c.get(1, "u1"); ok || c.items != nil {
		t.Fatal("削除しても残っている")
	}

	// 探しているあいだに forget されたら、そのあとの put では持たない。
	_, gen, _ = c.get(1, "u1")
	c.forget(1)
	c.put(gen, 1, "u1", items)
	if _, _, ok := c.get(1, "u1"); ok || c.items != nil {
		t.Fatal("探しているあいだに削除された結果を持った")
	}
}

// Issue #371: アップロードの削除と、replace=true での置き換えでも、持っている結果を消す。
func TestDiagramCandidatesCacheForgetOnUploadDelete(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p1"}`), append(auth, withJSON())...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body)
	}
	doc := mermaidDoc("app")
	upload := func(query string) {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "architecture.md")
		_, _ = fw.Write([]byte(doc))
		_ = mw.Close()
		w := do(t, h, http.MethodPost, "/api/projects/1/uploads"+query, &buf, append(auth, func(r *http.Request) {
			r.Header.Set("Content-Type", mw.FormDataContentType())
		})...)
		if w.Code != http.StatusCreated {
			t.Fatalf("upload: %d %s", w.Code, w.Body)
		}
	}
	cached := func() bool {
		t.Helper()
		if w := do(t, h, http.MethodGet, "/api/projects/1/diagram/candidates", nil, auth...); w.Code != http.StatusOK {
			t.Fatalf("candidates: %d %s", w.Code, w.Body)
		}
		return s.candidates.ok
	}

	upload("")
	if !cached() {
		t.Fatal("前提: 候補を持っていない")
	}
	// 置き換えで古い版（ID 1）を消したら、持っている結果を消す。
	upload("?replace=true")
	if s.candidates.ok || s.candidates.items != nil {
		t.Fatal("置き換えても候補が残っている")
	}
	if !cached() {
		t.Fatal("前提: 候補を持っていない")
	}
	// アップロード（ID 2）を削除したら、持っている結果を消す。
	if w := do(t, h, http.MethodDelete, "/api/projects/1/uploads/2", nil, auth...); w.Code != http.StatusNoContent {
		t.Fatalf("delete upload: %d %s", w.Code, w.Body)
	}
	if s.candidates.ok || s.candidates.items != nil {
		t.Fatal("アップロードを削除しても候補が残っている")
	}
}
