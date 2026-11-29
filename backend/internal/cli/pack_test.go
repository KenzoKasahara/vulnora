package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// writeTree は root の下に、"/" 区切りの相対パスと中身のファイルを作る。
func writeTree(t *testing.T, root string, files map[string]string) {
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

// symlinkOrSkip はシンボリックリンクを作る。作れない環境（権限のない Windows など）ではテストを飛ばす。
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("シンボリックリンクを作れません: %v", err)
	}
}

func packedNames(p *Pack) []string {
	names := make([]string, 0, len(p.entries))
	for _, e := range p.entries {
		names = append(names, e.rel)
	}
	slices.Sort(names)
	return names
}

// nonGitDir は、Git の作業コピーの外の一時ディレクトリを返す（t.TempDir はリポジトリの外にできる）。
func nonGitDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if git, err := exec.LookPath("git"); err == nil {
		cmd := exec.CommandContext(t.Context(), git, "rev-parse", "--is-inside-work-tree") //nolint:gosec // G204: テストで、LookPath で見つけた git を固定の引数で呼ぶ
		cmd.Dir = dir
		if out, err := cmd.Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
			t.Skip("一時ディレクトリが Git の作業コピーの中にあります")
		}
	}
	return dir
}

// git が使えないとき: .git と、ビルドの生成物と依存ライブラリの決まった一覧を除く。vendor は残す。
// 一覧は大文字小文字を区別し、.git は区別しない。
func TestCollectDirWithoutGit(t *testing.T) {
	ctx := context.Background()
	root := nonGitDir(t)
	writeTree(t, root, map[string]string{
		"README.md":                "# r",
		".env":                     "TOKEN=x",
		"src/app.py":               "print(1)",
		"src/.GIT/x":               "大文字小文字を区別せずに除く",
		".git/config":              "[core]",
		"node_modules/x/index.js":  "x",
		"sub/dist/bundle.js":       "x",
		"Build/out.txt":            "大文字で始まる名前は、決まった一覧に当たらない",
		"vendor/lib/a.go":          "package lib",
		"pkg/__pycache__/a.pyc":    "x",
		"app/.next/server/page.js": "x",
	})
	p, err := CollectDir(ctx, root, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".env", "Build/out.txt", "README.md", "src/app.py", "vendor/lib/a.go"}
	if got := packedNames(p); !slices.Equal(got, want) {
		t.Fatalf("送るファイル = %v, want %v", got, want)
	}
	if p.UsedGit || p.Note == "" {
		t.Errorf("git を使わない理由を表示する: UsedGit = %v, Note = %q", p.UsedGit, p.Note)
	}
	if p.DefaultDirs != 4 {
		t.Errorf("決まった一覧で除いたディレクトリ = %d, want 4", p.DefaultDirs)
	}
	if p.Files != 5 {
		t.Errorf("Files = %d, Bytes = %d", p.Files, p.Bytes)
	}
	tops := map[string]int{}
	for _, d := range p.Top {
		tops[d.Name] = d.Files
	}
	if tops["."] != 2 || tops["src/"] != 1 || tops["vendor/"] != 1 || tops["Build/"] != 1 || len(tops) != 4 {
		t.Errorf("最上位ごとの内訳 = %v", tops)
	}

	// -include-ignored では、決まった一覧でも除かない。.git はいつも除く。
	p, err = CollectDir(ctx, root, PackOptions{IncludeIgnored: true})
	if err != nil {
		t.Fatal(err)
	}
	got := packedNames(p)
	for _, rel := range []string{"node_modules/x/index.js", "sub/dist/bundle.js"} {
		if !slices.Contains(got, rel) {
			t.Errorf("-include-ignored で %s が送られない: %v", rel, got)
		}
	}
	for _, rel := range got {
		if strings.Contains(strings.ToLower(rel), ".git/") {
			t.Errorf(".git が送られる: %s", rel)
		}
	}
}

func TestCollectDirExcludes(t *testing.T) {
	ctx := context.Background()
	root := nonGitDir(t)
	writeTree(t, root, map[string]string{
		"README.md":        "r",
		"docs/a.md":        "a",
		"src/app.py":       "x",
		"src/app.min.js":   "x",
		"web/app.min.js":   "x",
		"lib/src/app.py":   "x",
		"vendor/x/y.go":    "x",
		"gen/vendor":       "vendor という名前のファイル（ディレクトリだけに当たる指定では除かない）",
		"keep/generated.c": "x",
	})
	p, err := CollectDir(ctx, root, PackOptions{Excludes: []string{"*.md", "*.min.js", "vendor/", "src/app.py", `keep\generated.c`}})
	if err != nil {
		t.Fatal(err)
	}
	// "src/app.py" は "/" を含むので、フォルダ直下からの相対パスとだけ比べる（lib/src/app.py は残る）。
	want := []string{"gen/vendor", "lib/src/app.py"}
	if got := packedNames(p); !slices.Equal(got, want) {
		t.Fatalf("送るファイル = %v, want %v", got, want)
	}
	if p.Excluded != 7 {
		t.Errorf("-exclude で除いた数 = %d, want 7", p.Excluded)
	}
}

func TestParseExcludes(t *testing.T) {
	for _, bad := range []string{"", "  ", "!keep.go", "**/*.js", "a/../b", "/", "[", strings.Repeat("a", 256)} {
		if _, err := parseExcludes([]string{bad}); err == nil {
			t.Errorf("%q を受け付けた", bad)
		}
	}
	if _, err := parseExcludes(make([]string, MaxExcludes+1)); err == nil {
		t.Error("数の上限を超えて受け付けた")
	}
	rules, err := parseExcludes([]string{"dist/", "/top.txt", "*.log"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		rel  string
		want bool
	}{
		{"dist/a.js", true},
		{"a/dist/b.js", true},
		{"dist", false}, // ファイルとしての dist には当たらない
		{"top.txt", true},
		{"a/top.txt", false},
		{"x/y/z.log", true},
		{"x/log", false},
	}
	for _, tt := range tests {
		if got := excludedAny(rules, tt.rel); got != tt.want {
			t.Errorf("excludedAny(%q) = %v, want %v", tt.rel, got, tt.want)
		}
	}
}

// シンボリックリンクはたどらず、フォルダの外のファイルを入れない（テスト必須の項目）。
func TestCollectDirSymlinks(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"outside.txt": "外のファイル", "d/inner.txt": "外のディレクトリ"})
	root := nonGitDir(t)
	writeTree(t, root, map[string]string{"a.txt": "a"})
	symlinkOrSkip(t, filepath.Join(outside, "outside.txt"), filepath.Join(root, "link.txt"))
	symlinkOrSkip(t, filepath.Join(outside, "d"), filepath.Join(root, "linkdir"))

	for _, opt := range []PackOptions{{}, {IncludeIgnored: true}} {
		p, err := CollectDir(ctx, root, opt)
		if err != nil {
			t.Fatal(err)
		}
		if got := packedNames(p); !slices.Equal(got, []string{"a.txt"}) {
			t.Fatalf("送るファイル = %v", got)
		}
		if p.Symlinks != 2 {
			t.Errorf("シンボリックリンク = %d, want 2", p.Symlinks)
		}
	}

	// -dir 自体がシンボリックリンクなら、実体のフォルダの中だけを見る。名前も実体のフォルダ名にする。
	link := filepath.Join(t.TempDir(), "alias")
	symlinkOrSkip(t, root, link)
	p, err := CollectDir(ctx, link, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := packedNames(p); !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("リンクの先: 送るファイル = %v", got)
	}
	if p.Name != filepath.Base(p.Root)+".tar.gz" {
		t.Errorf("名前 = %q", p.Name)
	}
}

// initRepo は root に Git のリポジトリを作る。git が無ければテストを飛ばす。外には通信しない。
func initRepo(t *testing.T, root string) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git がありません")
	}
	runGitT(t, git, root, "init", "-q")
	return git
}

func runGitT(t *testing.T, git, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), git, append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"}, args...)...) //nolint:gosec // G204: テストで、LookPath で見つけた git をテストが決めた引数で呼ぶ
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// git があるとき: .gitignore に従う。コミットされたものは、無視の指定に当たっても送る。決まった一覧は使わない。
func TestCollectDirWithGit(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	git := initRepo(t, root)
	writeTree(t, root, map[string]string{
		".gitignore":              "dist/\n*.log\n.env\n",
		"src/app.go":              "package main",
		"dist/bundle.js":          "x",
		"dist/committed.js":       "コミットしたもの",
		"debug.log":               "x",
		".env":                    "TOKEN=x",
		"node_modules/x/index.js": ".gitignore に無い",
		"untracked.txt":           "コミットしていないもの",
	})
	runGitT(t, git, root, "add", ".gitignore", "src/app.go", "node_modules/x/index.js")
	runGitT(t, git, root, "add", "-f", "dist/committed.js")
	runGitT(t, git, root, "commit", "-q", "-m", "init")

	p, err := CollectDir(ctx, root, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".gitignore", "dist/committed.js", "node_modules/x/index.js", "src/app.go", "untracked.txt"}
	if got := packedNames(p); !slices.Equal(got, want) {
		t.Fatalf("送るファイル = %v, want %v", got, want)
	}
	if !p.UsedGit || p.Ignored == 0 || p.DefaultDirs != 0 {
		t.Errorf("UsedGit = %v, Ignored = %d, DefaultDirs = %d", p.UsedGit, p.Ignored, p.DefaultDirs)
	}

	// -exclude は git の一覧にも効く。祖先のディレクトリに当たるものも除く。
	p, err = CollectDir(ctx, root, PackOptions{Excludes: []string{"node_modules/", "untracked.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := packedNames(p); !slices.Equal(got, []string{".gitignore", "dist/committed.js", "src/app.go"}) {
		t.Fatalf("-exclude: 送るファイル = %v", got)
	}

	// -include-ignored では、無視されたファイルも送る。.git は除く。
	p, err = CollectDir(ctx, root, PackOptions{IncludeIgnored: true})
	if err != nil {
		t.Fatal(err)
	}
	got := packedNames(p)
	for _, rel := range []string{".env", "debug.log", "dist/bundle.js"} {
		if !slices.Contains(got, rel) {
			t.Errorf("-include-ignored で %s が送られない: %v", rel, got)
		}
	}
	for _, rel := range got {
		if strings.HasPrefix(rel, ".git/") {
			t.Fatalf(".git が送られる: %s", rel)
		}
	}

	// リポジトリの中のサブフォルダを指定したら、その中だけを送る。
	p, err = CollectDir(ctx, filepath.Join(root, "src"), PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := packedNames(p); !slices.Equal(got, []string{"app.go"}) {
		t.Fatalf("サブフォルダ: 送るファイル = %v", got)
	}
}

// git の一覧に、途中のディレクトリがシンボリックリンクになったファイルがあっても、リンクの先を入れない。
func TestCollectDirGitSymlinkedParent(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"lib/a.go": "外のファイル"})
	root := t.TempDir()
	git := initRepo(t, root)
	writeTree(t, root, map[string]string{"lib/a.go": "package lib", "main.go": "package main"})
	runGitT(t, git, root, "add", ".")
	runGitT(t, git, root, "commit", "-q", "-m", "init")
	// コミットしたあとで、lib を外を指すリンクに差し替える（インデックスには lib/a.go が残る）。
	if err := os.RemoveAll(filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join(outside, "lib"), filepath.Join(root, "lib"))

	p, err := CollectDir(ctx, root, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := packedNames(p); slices.Contains(got, "lib/a.go") {
		t.Fatalf("リンクの先のファイルが送られる: %v", got)
	}
}

// 取り込むフォルダのリポジトリの設定（core.fsmonitor）で、外部のプログラムを動かさない。
func TestCollectDirIgnoresFsmonitor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("フックをシェルスクリプトで書くため")
	}
	ctx := context.Background()
	root := t.TempDir()
	git := initRepo(t, root)
	marker := filepath.Join(t.TempDir(), "ran")
	hook := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o700); err != nil { //nolint:gosec // G306: テスト用のフックで、実行の権限が要る
		t.Fatal(err)
	}
	writeTree(t, root, map[string]string{"a.go": "package a"})
	runGitT(t, git, root, "add", ".")
	runGitT(t, git, root, "config", "core.fsmonitor", hook)

	if _, err := CollectDir(ctx, root, PackOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("リポジトリの core.fsmonitor が動いた")
	}
}

func TestCollectDirLimits(t *testing.T) {
	ctx := context.Background()
	root := nonGitDir(t)
	writeTree(t, root, map[string]string{"a.txt": "12345", "b.txt": "67890"})
	defer func(f int, b int64) { limitFiles, limitBytes = f, b }(limitFiles, limitBytes)

	limitFiles = 1
	if _, err := CollectDir(ctx, root, PackOptions{}); err == nil || !strings.Contains(err.Error(), "ファイル数が上限") {
		t.Errorf("ファイル数: err = %v", err)
	}
	limitFiles, limitBytes = MaxPackFiles, 9
	if _, err := CollectDir(ctx, root, PackOptions{}); err == nil || !strings.Contains(err.Error(), "サイズが上限") {
		t.Errorf("サイズ: err = %v", err)
	}
	limitBytes = 10
	if _, err := CollectDir(ctx, root, PackOptions{}); err != nil {
		t.Errorf("ちょうど上限: err = %v", err)
	}
}

func TestCollectDirErrors(t *testing.T) {
	ctx := context.Background()
	root := nonGitDir(t)
	file := filepath.Join(root, "f.txt")
	writeTree(t, root, map[string]string{"f.txt": "x", "only/node_modules/a.js": "x"})
	for _, tt := range []struct {
		dir  string
		opt  PackOptions
		want string
	}{
		{"", PackOptions{}, "-dir"},
		{filepath.Join(root, "missing"), PackOptions{}, "開けません"},
		{file, PackOptions{}, "フォルダではありません"},
		{filepath.Join(root, "only"), PackOptions{}, "送るファイルがありません"},
		{root, PackOptions{Excludes: []string{"!x"}}, "否定"},
	} {
		if _, err := CollectDir(ctx, tt.dir, tt.opt); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("CollectDir(%q): err = %v, want %q", tt.dir, err, tt.want)
		}
	}
}

func readTarGz(t *testing.T, b []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.Uname != "" || h.Uid != 0 || h.Mode != 0o644 {
			t.Errorf("%s: Typeflag = %c, Uname = %q, Uid = %d, Mode = %o", h.Name, h.Typeflag, h.Uname, h.Uid, h.Mode)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = string(body)
	}
}

// tar の中の名前は "/" 区切りの相対パスで、フォルダのフルパスを含まない。
func TestWriteTarGz(t *testing.T) {
	ctx := context.Background()
	root := nonGitDir(t)
	files := map[string]string{"a.txt": "a", "src/深い/b.go": "package b", "empty.txt": ""}
	writeTree(t, root, files)
	p, err := CollectDir(ctx, root, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := p.WriteTarGz(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	got := readTarGz(t, buf.Bytes())
	if len(got) != len(files) {
		t.Fatalf("tar の中身 = %v", got)
	}
	for rel, body := range files {
		if got[rel] != body {
			t.Errorf("%s = %q, want %q", rel, got[rel], body)
		}
	}
	if bytes.Contains(buf.Bytes(), []byte(root)) {
		t.Error("tar.gz にフォルダのフルパスが入っている")
	}

	// 集めたあとに同じファイルが大きくなったら、送る前の上限の確認を超えないよう途中でやめる。
	f, err := os.OpenFile(filepath.Join(root, "a.txt"), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // G304: テストの一時ディレクトリの中の、固定の名前のファイル
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("増えた"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteTarGz(ctx, io.Discard); err == nil || !strings.Contains(err.Error(), "変わりました") {
		t.Errorf("大きくなった: err = %v", err)
	}
}

// 集めたあとに、ファイルがフォルダの外を指すシンボリックリンクに差し替わったら、リンクの先を送らずに途中でやめる。
func TestWriteTarGzSwappedToSymlink(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"outside.txt": "外のファイル"})
	root := nonGitDir(t)
	writeTree(t, root, map[string]string{"a.txt": "a"})
	p, err := CollectDir(ctx, root, PackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "a.txt")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join(outside, "outside.txt"), target)
	var buf bytes.Buffer
	if err := p.WriteTarGz(ctx, &buf); err == nil || !strings.Contains(err.Error(), "変わりました") {
		t.Errorf("err = %v", err)
	}
	if bytes.Contains(buf.Bytes(), []byte("外のファイル")) {
		t.Error("リンクの先の中身を書いた")
	}
}

func TestArchiveName(t *testing.T) {
	tests := []struct{ root, want string }{
		{filepath.Join("home", "user", "my-repo"), "my-repo.tar.gz"},
		{filepath.Join("x", "顧客 A"), "顧客 A.tar.gz"},
		{string(filepath.Separator), "folder.tar.gz"},
		{filepath.Join("x", "a\tb"), "a_b.tar.gz"},
	}
	if runtime.GOOS == "windows" {
		tests = append(tests, struct{ root, want string }{`C:\`, "folder.tar.gz"})
	}
	for _, tt := range tests {
		if got := archiveName(tt.root); got != tt.want {
			t.Errorf("archiveName(%q) = %q, want %q", tt.root, got, tt.want)
		}
	}
	long := archiveName(filepath.Join("x", strings.Repeat("あ", 200)))
	if len(long) > 200 || !strings.HasSuffix(long, ".tar.gz") || !strings.HasPrefix(long, "あ") {
		t.Errorf("長い名前: %d バイト %q", len(long), long)
	}
}

func TestUsableName(t *testing.T) {
	for rel, want := range map[string]bool{
		"a/b.go":                         true,
		"日本語/ファイル.txt":                   true,
		"a:b":                            false,
		`a\b`:                            false,
		"a/../b":                         false,
		"a/.git/config":                  false,
		"a/.GIT./config":                 false,
		strings.Repeat("a", 256):         false,
		"ok/" + strings.Repeat("a", 255): true,
		"bad\xff":                        false,
		"esc\x1b[2Jname":                 false, // 端末の表示を書き換える ESC
		"line\nbreak":                    false,
		"del\x7f":                        false,
	} {
		if got := usableName(rel); got != want {
			t.Errorf("usableName(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestFormatBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 5 << 20: "5.0 MB", 2 << 30: "2.0 GB"} {
		if got := FormatBytes(n); got != want {
			t.Errorf("FormatBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
