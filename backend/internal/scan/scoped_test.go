package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// listFiles は root の下の通常のファイルとシンボリックリンクを、/ 区切りの相対パスで返す。
func listFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func matcher(t *testing.T, include, exclude []string) *scanscope.Matcher {
	t.Helper()
	sc, msg := scanscope.Normalize(scanscope.Scope{Include: include, Exclude: exclude, Tools: scanscope.AllTools})
	if msg != "" {
		t.Fatal(msg)
	}
	m, err := scanscope.NewMatcher(sc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Issue #248: 条件に合う通常のファイルだけを、同じ相対パスで並べる。シンボリックリンクはたどらず、ルートの直下の uN 以外は使わない。
func TestBuildScopedTree(t *testing.T) {
	project := t.TempDir()
	src := filepath.Join(project, "source")
	writeFiles(t, src, map[string]string{
		"u1/src/a.go":            "a",
		"u1/src/testdata/key.go": "k",
		"u1/docs/readme.md":      "r",
		"u2/infra/main.tf":       "tf",
		"u2/src/b.go":            "b",
		"tmp/src/x.go":           "ルートの直下の uN 以外は使わない",
	})
	dst := filepath.Join(project, "scoped", "7")
	// 前の回の残りは作り直すときに消す。
	writeFiles(t, dst, map[string]string{"u9/old.go": "old"})

	n, err := buildScopedTree(project, "source", filepath.Join("scoped", "7"), matcher(t, []string{"src/", "infra/"}, []string{"**/testdata/"}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"u1/src/a.go", "u2/infra/main.tf", "u2/src/b.go"}
	if got := listFiles(t, dst); !slices.Equal(got, want) || n != len(want) {
		t.Fatalf("並べたファイル = %v（%d 件）, want %v", got, n, want)
	}
	// 中身は元と同じ（ハードリンクかコピー）。
	b, err := os.ReadFile(filepath.Join(dst, "u2", "infra", "main.tf")) //nolint:gosec // G304: テストの一時ディレクトリの中の、固定の名前のファイル
	if err != nil || string(b) != "tf" {
		t.Fatalf("中身 = %q, err = %v", b, err)
	}

	// 合うファイルがなければ 0 件。
	n, err = buildScopedTree(project, "source", filepath.Join("scoped", "8"), matcher(t, []string{"nothing/"}, nil))
	if err != nil || n != 0 {
		t.Fatalf("合わない条件: n = %d, err = %v", n, err)
	}
}

// Issue #248: シンボリックリンク（ファイルとディレクトリ）は、条件に合う名前でもたどらず、木に入れない（テスト必須の範囲）。
// リンクを作れない環境（権限のない Windows など）では飛ばす。check のターゲット（Linux のコンテナ）では必ず流れる。
func TestBuildScopedTreeSkipsSymlinks(t *testing.T) {
	project := t.TempDir()
	src := filepath.Join(project, "source")
	writeFiles(t, src, map[string]string{"u1/src/a.go": "a"})
	outside := t.TempDir()
	writeFiles(t, outside, map[string]string{"outside.go": "外のファイル"})
	if err := os.Symlink(filepath.Join(outside, "outside.go"), filepath.Join(src, "u1", "src", "link.go")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "u1", "src", "linkdir")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	// u1 自体がリンクの場合も、たどらない。
	if err := os.Symlink(outside, filepath.Join(src, "u2")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	dst := filepath.Join(project, "scoped", "1")
	n, err := buildScopedTree(project, "source", filepath.Join("scoped", "1"), matcher(t, []string{"**"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := listFiles(t, dst); !slices.Equal(got, []string{"u1/src/a.go"}) || n != 1 {
		t.Fatalf("並べたファイル = %v（%d 件）", got, n)
	}
}

// Issue #248: スキャンを受け付けるときに条件を写し、選んだツールのタスクだけを作る。
// 実行では条件に合うファイルだけの木を /src にマウントし、終わったら消す。合うファイルがなければスキャンを失敗にする。
func TestScanWithScope(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{
		"semgrep":  `{"results":[{"check_id":"x.y","path":"/src/u1/src/a.py","start":{"line":1},"end":{"line":1},"extra":{"message":"m","severity":"WARNING"}}]}`,
		"gitleaks": `[]`,
	}}
	sc, st, ws := newScanner(t, r)
	writeFiles(t, ws.UploadSourceDir(1, 1), map[string]string{"src/a.py": "import os\n", "docs/b.md": "b"})

	setScope := func(s scanscope.Scope) {
		t.Helper()
		n, msg := scanscope.Normalize(s)
		if msg != "" {
			t.Fatal(msg)
		}
		if _, err := st.SetScanScope(ctx, 1, scanscope.Encode(n)); err != nil {
			t.Fatal(err)
		}
	}
	setScope(scanscope.Scope{Include: []string{"src/"}, Tools: []string{"sast", "secrets"}})
	id, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	// 受け付けたあとにプロジェクトの条件を変えても、このスキャンは写した条件を使う。
	setScope(scanscope.Scope{Include: []string{"nothing/"}, Tools: scanscope.AllTools})

	run, _ := st.GetScanRun(ctx, id)
	var tools []string
	for _, tk := range run.Tasks {
		tools = append(tools, tk.Tool)
	}
	if !slices.Equal(tools, []string{"semgrep", "gitleaks"}) {
		t.Fatalf("タスク = %v", tools)
	}
	if !strings.Contains(string(run.Scope), `"src/"`) {
		t.Fatalf("写した条件 = %s", run.Scope)
	}

	scoped := ws.ScopedSourceDir(1, id)
	var mounted []string
	r.onCreate = func(args []string) {
		for _, a := range args {
			if strings.HasSuffix(a, ",target="+mountSource+",readonly") {
				mounted = append(mounted, a)
				// 実行中は、条件に合うファイルだけが並んでいる。
				if got := listFiles(t, scoped); !slices.Equal(got, []string{"u1/src/a.py"}) {
					t.Errorf("実行中の木 = %v", got)
				}
			}
		}
	}
	sc.execute(ctx, id)
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || run.Counts.Total != 1 {
		t.Fatalf("status = %s, total = %d, tasks = %+v", run.Status, run.Counts.Total, run.Tasks)
	}
	if len(mounted) != 2 {
		t.Fatalf("スキャン対象のマウント = %v", mounted)
	}
	for _, m := range mounted {
		if !strings.Contains(m, "source="+scoped+",") {
			t.Errorf("条件に合うファイルだけの木をマウントしていない: %s", m)
		}
	}
	// 検出結果のパスは、条件がないときと同じ（u1/...）。
	fs, _, _ := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
	if len(fs) != 1 || fs[0].FilePath != "u1/src/a.py" {
		t.Fatalf("検出結果 = %+v", fs)
	}
	if _, err := os.Stat(scoped); !os.IsNotExist(err) {
		t.Fatalf("終わったあとに木が残っている: %v", err)
	}

	// いまの条件（nothing/）では合うファイルがないので、スキャンを失敗にする。ツールは動かさず、木も残さない。
	// 待機中のタスクも失敗にして、再実行できるようにする。
	r.onCreate = func([]string) { t.Error("合うファイルがないのにツールを動かした") }
	id2, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id2)
	run2, _ := st.GetScanRun(ctx, id2)
	if run2.Status != store.StatusFailed || !strings.Contains(run2.Error, "条件に合うファイルがありません") {
		t.Fatalf("合うファイルがない: status = %s, error = %q", run2.Status, run2.Error)
	}
	for _, tk := range run2.Tasks {
		if tk.Status != store.StatusFailed || !strings.Contains(tk.Error, "条件に合うファイルがありません") {
			t.Fatalf("タスク = %+v", tk)
		}
	}
	if _, err := os.Stat(ws.ScopedSourceDir(1, id2)); !os.IsNotExist(err) {
		t.Fatalf("失敗したあとに木が残っている: %v", err)
	}
	// 再実行は、プロジェクトのいまの条件（src/ に直した）ではなく、受け付けたときの写し（nothing/）を使う。
	setScope(scanscope.Scope{Include: []string{"src/"}, Tools: scanscope.AllTools})
	if n, err := st.RetryScanRun(ctx, id2); err != nil || n != 4 {
		t.Fatalf("再実行: n = %d, err = %v", n, err)
	}
	sc.execute(ctx, id2)
	if run2, _ = st.GetScanRun(ctx, id2); run2.Status != store.StatusFailed || !strings.Contains(run2.Error, "条件に合うファイルがありません") {
		t.Fatalf("再実行: status = %s, error = %q", run2.Status, run2.Error)
	}
}

// Issue #248: 条件のあるスキャンで失敗したツールを再実行すると、写した条件で木を作り直してマウントする。
func TestRetryWithScopeRebuildsTree(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{
		outputs: map[string]string{"semgrep": `{"results":[]}`, "gitleaks": `[]`},
		exit:    map[string]int{"semgrep": 2},
	}
	sc, st, ws := newScanner(t, r)
	writeFiles(t, ws.UploadSourceDir(1, 1), map[string]string{"src/a.py": "a", "docs/b.md": "b"})
	n, msg := scanscope.Normalize(scanscope.Scope{Include: []string{"src/"}, Tools: []string{"sast", "secrets"}})
	if msg != "" {
		t.Fatal(msg)
	}
	if _, err := st.SetScanScope(ctx, 1, scanscope.Encode(n)); err != nil {
		t.Fatal(err)
	}
	id, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	if run, _ := st.GetScanRun(ctx, id); run.Status != store.StatusPartial {
		t.Fatalf("1回目: status = %s", run.Status)
	}
	// プロジェクトの条件を消してから再実行しても、写した条件（src/ だけ）で木を作り直す。
	if _, err := st.SetScanScope(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	r.exit = nil
	var trees [][]string
	r.onCreate = func(args []string) {
		for _, a := range args {
			if strings.HasSuffix(a, ",target="+mountSource+",readonly") {
				if !strings.Contains(a, "source="+ws.ScopedSourceDir(1, id)+",") {
					t.Errorf("再実行で木をマウントしていない: %s", a)
				}
				trees = append(trees, listFiles(t, ws.ScopedSourceDir(1, id)))
			}
		}
	}
	if _, err := st.RetryScanRun(ctx, id); err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	if run, _ := st.GetScanRun(ctx, id); run.Status != store.StatusSucceeded {
		t.Fatalf("再実行: status = %s", run.Status)
	}
	if len(trees) != 1 || !slices.Equal(trees[0], []string{"u1/src/a.py"}) {
		t.Fatalf("再実行の木 = %v", trees)
	}
	if _, err := os.Stat(ws.ScopedSourceDir(1, id)); !os.IsNotExist(err) {
		t.Fatalf("再実行のあとに木が残っている: %v", err)
	}
}

// 条件なしのスキャンは、いままでどおりスキャン対象のルートをそのままマウントし、木を作らない。
func TestScanWithoutScopeMountsSource(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{"semgrep": `{"results":[]}`}}
	sc, st, ws := newScanner(t, r)
	var mounted []string
	r.onCreate = func(args []string) {
		for _, a := range args {
			if strings.HasSuffix(a, ",target="+mountSource+",readonly") {
				mounted = append(mounted, a)
			}
		}
	}
	id, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	run, _ := st.GetScanRun(ctx, id)
	if run.Scope != nil || len(run.Tasks) != len(Tools()) {
		t.Fatalf("scope = %s, tasks = %d", run.Scope, len(run.Tasks))
	}
	if len(mounted) == 0 {
		t.Fatal("スキャン対象をマウントしていない")
	}
	for _, m := range mounted {
		if !strings.Contains(m, "source="+ws.SourceDir(1)+",") {
			t.Errorf("スキャン対象のルートをマウントしていない: %s", m)
		}
	}
	if _, err := os.Stat(filepath.Join(ws.ProjectDir(1), "scoped")); !os.IsNotExist(err) {
		t.Fatalf("条件なしで木を作った: %v", err)
	}
}
