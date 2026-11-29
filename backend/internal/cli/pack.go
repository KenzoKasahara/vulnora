package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ローカルのフォルダの取り込み（Issue #175）。
//
// CLI がフォルダを tar.gz に固め、既存のアップロード API へ送る。サーバーにパスを渡して読ませる API は作らない
// （トークンを持つ人が、サーバーの実行ユーザーで読めるファイルを取り込めてしまうため。要件17.5）。
// サーバーの取り込み処理（内容による形式の確認、保存名の生成、展開後の上限、通常のファイル以外を飛ばす処理）はそのまま効く。
//
// 送るもの:
//   - .git はいつも除く
//   - 既定は .gitignore に従う（git があり、フォルダが Git の作業コピーのとき。git ls-files で一覧を作る）
//   - git が無いか作業コピーでなければ、ビルドの生成物と依存ライブラリの決まった一覧（defaultExcludedDirs）を除く
//   - IncludeIgnored なら、無視されたファイルも送る（決まった一覧でも除かない）
//   - Excludes はいつも効く
//   - シンボリックリンク、通常のファイルとディレクトリ以外は、たどらずに飛ばす。指定したフォルダの外のファイルは入れない

// 上限。internal/upload と同じ値（cli はほかの internal パッケージに依存しないため写して持つ。そろっていることはテストで確かめる）。
const (
	MaxPackBytes    int64 = 2 << 30 // 展開後の合計 2GB
	MaxPackFiles          = 200_000
	MaxPackNameByte       = 255 // パスの要素1つの長さ（バイト）
)

// limitFiles と limitBytes は、送る前に確かめる上限。テストで小さくできるように変数にする。
var (
	limitFiles       = MaxPackFiles
	limitBytes int64 = MaxPackBytes
)

// MaxExcludes は -exclude の数の上限。
const MaxExcludes = 64

// gitTimeout は、ファイルの一覧を作る git の呼び出しの上限。
const gitTimeout = 2 * time.Minute

// defaultExcludedDirs は、git が使えないときに除くディレクトリの名前（ビルドの生成物と依存ライブラリ）。
// どの階層でも、名前で判定する。ビルドツールが作るのは小文字の名前なので、大文字小文字を区別する（Build のような
// ソースのディレクトリを除かないため。2026-11-23 に利用者と合意、#175）。vendor は SCA の対象なので入れない。
var defaultExcludedDirs = []string{
	"node_modules", "dist", "build", "out", "target", ".next", ".nuxt",
	".venv", "venv", "__pycache__", ".pytest_cache", ".gradle", "coverage",
}

// PackOptions は、フォルダから送るものを選ぶ指定。
type PackOptions struct {
	IncludeIgnored bool
	Excludes       []string
}

// DirStat は、最上位の要素（ディレクトリか、フォルダ直下のファイル）ごとの、送るファイルの数とサイズ。
type DirStat struct {
	Name  string
	Files int
	Bytes int64
}

// Pack は、フォルダから送るファイルの一覧と、その内訳。
type Pack struct {
	Root    string // フォルダの実体の絶対パス（この PC の中だけで使う。サーバーへは送らない）
	Name    string // サーバーへ送るアップロードの名前（フォルダ名.tar.gz）
	UsedGit bool   // .gitignore に従って一覧を作ったか
	Note    string // git を使わなかった理由（UsedGit が false で、IncludeIgnored でないとき）

	Files int
	Bytes int64

	Ignored     int // .gitignore で除いた項目（ディレクトリはまとめて1件）
	DefaultDirs int // 決まった一覧で除いたディレクトリ
	Excluded    int // -exclude で除いたファイルとディレクトリ
	Symlinks    int // シンボリックリンク
	Other       int // 通常のファイル以外、使えない名前、読めないもの

	Top []DirStat

	entries []packEntry
}

type packEntry struct {
	rel  string // "/" 区切りの相対パス
	info fs.FileInfo
}

// excludeRule は -exclude の1つ。
type excludeRule struct {
	pattern  string
	dirOnly  bool // "dist/" のように "/" で終わる
	anchored bool // "a/b" や "/a" のように途中か先頭に "/" がある。フォルダの中の相対パス全体と比べる
}

// parseExcludes は -exclude を検証する。.gitignore に近い形にするが、"!"（否定）と "**" は使えない。
func parseExcludes(patterns []string) ([]excludeRule, error) {
	if len(patterns) > MaxExcludes {
		return nil, fmt.Errorf("-exclude は %d 個までです", MaxExcludes)
	}
	rules := make([]excludeRule, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		switch {
		case p == "" || len(p) > 255 || !utf8.ValidString(p) || strings.ContainsRune(p, 0):
			return nil, fmt.Errorf("-exclude %q は使えません", raw)
		case strings.HasPrefix(p, "!"):
			return nil, fmt.Errorf("-exclude %q: \"!\"（否定）は使えません", raw)
		case strings.Contains(p, "**"):
			return nil, fmt.Errorf("-exclude %q: \"**\" は使えません。名前だけ（例: *.min.js）を書くと、どの階層にも当たります", raw)
		}
		p = strings.ReplaceAll(p, "\\", "/")
		r := excludeRule{}
		if strings.HasSuffix(p, "/") {
			r.dirOnly = true
			p = strings.TrimRight(p, "/")
		}
		if strings.Contains(p, "/") {
			r.anchored = true
			p = strings.TrimLeft(p, "/")
		}
		if p == "" || p == "." || slices.Contains(strings.Split(p, "/"), "..") {
			return nil, fmt.Errorf("-exclude %q は使えません", raw)
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("-exclude %q の書き方が正しくありません", raw)
		}
		r.pattern = p
		rules = append(rules, r)
	}
	return rules, nil
}

// excludedPath は、rel（"/" 区切り）そのものが rules に当たるかを返す。祖先は見ない。
func excludedPath(rules []excludeRule, rel string, isDir bool) bool {
	base := path.Base(rel)
	for _, r := range rules {
		if r.dirOnly && !isDir {
			continue
		}
		target := base
		if r.anchored {
			target = rel
		}
		if ok, _ := path.Match(r.pattern, target); ok {
			return true
		}
	}
	return false
}

// excludedAny は、rel の祖先のディレクトリか rel そのものが rules に当たるかを返す（git の一覧はファイルだけを並べるため）。
func excludedAny(rules []excludeRule, rel string) bool {
	segs := strings.Split(rel, "/")
	for i := 1; i < len(segs); i++ {
		if excludedPath(rules, strings.Join(segs[:i], "/"), true) {
			return true
		}
	}
	return excludedPath(rules, rel, false)
}

// isGitName は、パスの要素が .git かを返す（大文字小文字と、Windows で無視される末尾の "." と " " を区別しない）。
func isGitName(seg string) bool {
	return strings.EqualFold(strings.TrimRight(seg, ". "), ".git")
}

func isDefaultExcludedDir(name string) bool {
	return slices.Contains(defaultExcludedDirs, name)
}

// usableName は、サーバーがそのまま展開できる名前かを返す（internal/upload の safeRel が飛ばす名前を、先に除く）。
func usableName(rel string) bool {
	if rel == "" || !utf8.ValidString(rel) || strings.ContainsAny(rel, ":\\") {
		return false
	}
	// 制御文字（改行や ESC）を含む名前は、端末に表示すると表示を偽装できるので送らない。
	if strings.ContainsFunc(rel, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || len(seg) > MaxPackNameByte || isGitName(seg) {
			return false
		}
	}
	return true
}

// archiveName は、サーバーへ送るアップロードの名前を、フォルダ名から作る。フルパス（利用者名を含みうる）は送らない。
func archiveName(root string) string {
	name := filepath.Base(root)
	if name == "." || name == string(filepath.Separator) || name == "" || strings.HasSuffix(name, ":") || strings.HasSuffix(name, `:\`) {
		name = "folder"
	}
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, name)
	const suffix = ".tar.gz"
	for len(name)+len(suffix) > 200 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name + suffix
}

// CollectDir は、フォルダから送るファイルを集める。送る前に上限を確かめ、超えたらエラーにする。
// ファイルの中身はまだ読まない（WriteTarGz で読む）。
func CollectDir(ctx context.Context, dir string, opt PackOptions) (*Pack, error) {
	if dir == "" {
		return nil, errors.New("-dir で取り込むフォルダを指定してください")
	}
	rules, err := parseExcludes(opt.Excludes)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	// -dir 自体がシンボリックリンクでも、実体のフォルダの中だけを見る。
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("フォルダを開けません: %s", dir)
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("フォルダではありません: %s", dir)
	}
	p := &Pack{Root: root, Name: archiveName(root)}

	var files []string
	if !opt.IncludeIgnored {
		var note string
		files, note, err = gitFiles(ctx, root, p)
		if err != nil {
			return nil, err
		}
		p.UsedGit = files != nil
		p.Note = note
	}
	if p.UsedGit {
		err = p.addListed(files, rules)
	} else {
		err = p.walk(ctx, rules, !opt.IncludeIgnored)
	}
	if err != nil {
		return nil, err
	}
	if len(p.entries) == 0 {
		return nil, errors.New("送るファイルがありません")
	}
	slices.SortFunc(p.Top, func(a, b DirStat) int { return strings.Compare(a.Name, b.Name) })
	return p, nil
}

// add は送るファイルを1つ加え、上限を確かめる。
func (p *Pack) add(rel string, info fs.FileInfo) error {
	if p.Files+1 > limitFiles {
		return fmt.Errorf("ファイル数が上限（%d）を超えます。-exclude で除くか、フォルダを分けてください", limitFiles)
	}
	if p.Bytes+info.Size() > limitBytes {
		return errors.New("合計のサイズが上限（2GB）を超えます。-exclude で除くか、フォルダを分けてください")
	}
	p.entries = append(p.entries, packEntry{rel: rel, info: info})
	p.Files++
	p.Bytes += info.Size()
	top := "."
	if j := strings.IndexByte(rel, '/'); j >= 0 {
		top = rel[:j+1]
	}
	i := slices.IndexFunc(p.Top, func(d DirStat) bool { return d.Name == top })
	if i < 0 {
		p.Top = append(p.Top, DirStat{Name: top})
		i = len(p.Top) - 1
	}
	p.Top[i].Files++
	p.Top[i].Bytes += info.Size()
	return nil
}

// walk は、.git と（useDefault なら）決まった一覧と rules に当たるディレクトリを飛ばしながら、フォルダの中を見て回る。
// シンボリックリンクはたどらない（WalkDir はリンクの先に入らない）。
func (p *Pack) walk(ctx context.Context, rules []excludeRule, useDefault bool) error {
	return filepath.WalkDir(p.Root, func(full string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if full == p.Root {
			return err
		}
		relOS, relErr := filepath.Rel(p.Root, full)
		if relErr != nil || !filepath.IsLocal(relOS) {
			return fmt.Errorf("フォルダの外を指しています")
		}
		rel := filepath.ToSlash(relOS)
		if err != nil {
			// 読めないディレクトリやファイルは飛ばす。
			p.Other++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		typ := d.Type()
		switch {
		case typ&fs.ModeSymlink != 0:
			p.Symlinks++
			return nil
		case d.IsDir():
			switch {
			case isGitName(d.Name()):
				return fs.SkipDir
			case useDefault && isDefaultExcludedDir(d.Name()):
				p.DefaultDirs++
				return fs.SkipDir
			case excludedPath(rules, rel, true):
				p.Excluded++
				return fs.SkipDir
			case !usableName(rel):
				p.Other++
				return fs.SkipDir
			}
			return nil
		case !typ.IsRegular():
			p.Other++
			return nil
		case excludedPath(rules, rel, false):
			p.Excluded++
			return nil
		case !usableName(rel):
			p.Other++
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			p.Other++
			return nil
		}
		return p.add(rel, info)
	})
}

// addListed は、git の一覧のファイルを確かめて加える。
func (p *Pack) addListed(files []string, rules []excludeRule) error {
	checkedDirs := map[string]bool{}
	for _, rel := range files {
		if !usableName(rel) || !filepath.IsLocal(filepath.FromSlash(rel)) {
			p.Other++
			continue
		}
		if excludedAny(rules, rel) {
			p.Excluded++
			continue
		}
		// 途中のディレクトリがシンボリックリンクなら、フォルダの外を指しうるので入れない。
		if !p.parentsAreDirs(rel, checkedDirs) {
			p.Symlinks++
			continue
		}
		info, err := os.Lstat(filepath.Join(p.Root, filepath.FromSlash(rel)))
		switch {
		case err != nil:
			// 一覧にあるが手元で消したファイルなど。
			p.Other++
			continue
		case info.Mode()&fs.ModeSymlink != 0:
			p.Symlinks++
			continue
		case !info.Mode().IsRegular():
			// サブモジュールや入れ子のリポジトリ（ディレクトリとして並ぶ）、特殊なファイル。
			p.Other++
			continue
		}
		if err := p.add(rel, info); err != nil {
			return err
		}
	}
	return nil
}

// parentsAreDirs は、rel の途中のディレクトリがどれもシンボリックリンクでない、ふつうのディレクトリなら true を返す。
func (p *Pack) parentsAreDirs(rel string, checked map[string]bool) bool {
	segs := strings.Split(rel, "/")
	for i := 1; i < len(segs); i++ {
		dir := strings.Join(segs[:i], "/")
		ok, seen := checked[dir]
		if !seen {
			info, err := os.Lstat(filepath.Join(p.Root, filepath.FromSlash(dir)))
			ok = err == nil && info.IsDir() && info.Mode()&fs.ModeSymlink == 0
			checked[dir] = ok
		}
		if !ok {
			return false
		}
	}
	return true
}

// gitFiles は、.gitignore に従ったファイルの一覧を git で作る。
// git が無いか、root が Git の作業コピーでなければ、nil と理由を返す（エラーにはしない）。
//
// 取り込むフォルダは信頼できない入力として扱う。リポジトリの設定（.git/config）から外部のプログラムを動かせる
// core.fsmonitor を、コマンドラインの -c で止める（-c はリポジトリの設定より優先される）。出力は端末に出さないので pager は動かない。
func gitFiles(ctx context.Context, root string, p *Pack) ([]string, string, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return nil, "git が見つからないため、.gitignore を使わずに、ビルドの生成物と依存ライブラリの決まった一覧を除きます", nil
	}
	out, err := runGit(ctx, git, root, "rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		return nil, "Git の作業コピーではないため、.gitignore を使わずに、ビルドの生成物と依存ライブラリの決まった一覧を除きます", nil
	}
	out, err = runGit(ctx, git, root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, "", fmt.Errorf("git でファイルの一覧を作れません: %w", err)
	}
	files := splitZ(out)
	// 内訳の表示のためだけに、無視された項目を数える（ディレクトリはまとめて1件）。数えられなくても続ける。
	if ign, err := runGit(ctx, git, root, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"); err == nil {
		p.Ignored = len(splitZ(ign))
	}
	if files == nil {
		files = []string{}
	}
	// --cached はインデックスの順、--others は後ろに並ぶ。同じ名前が2回出ることがあるので除く。
	slices.Sort(files)
	return slices.Compact(files), "", nil
}

func runGit(ctx context.Context, git, root string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	// rev-parse と ls-files はフックを動かさないが、念のためフックの置き場も空（存在しないファイル）に向ける。
	full := append([]string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "core.untrackedCache=false", "-c", "core.quotePath=false"}, args...)
	cmd := exec.CommandContext(ctx, git, full...) //nolint:gosec // G204: git の実体は LookPath で、引数は固定。シェルを通さない
	cmd.Dir = root
	// GIT_DIR や GIT_INDEX_FILE などで、別のリポジトリを見に行かないよう、GIT_ で始まる環境変数は渡さない。
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "GIT_") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// stderr はこの PC の利用者にだけ見せる。長すぎるものは切る。
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500]
		}
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return out, nil
}

func splitZ(b []byte) []string {
	var out []string
	for _, s := range strings.Split(string(b), "\x00") {
		if s != "" {
			out = append(out, strings.TrimSuffix(s, "/"))
		}
	}
	return out
}

// WriteTarGz は、集めたファイルを tar.gz にして w に書く。
// 集めたあとにファイルがシンボリックリンク（フォルダの外を指しうる）や特殊なファイルに差し替わっていたら、開いたものが
// 集めたときと同じファイルかを os.SameFile で確かめ、違えば途中でやめてエラーにする。
// サイズが変わっていてもやめる（送る前の上限の確認を、あとから大きくしたファイルで超えないように）。
func (p *Pack) WriteTarGz(ctx context.Context, w io.Writer) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, e := range p.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := writeEntry(tw, p.Root, e); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeEntry(tw *tar.Writer, root string, e packEntry) error {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(e.rel))) //nolint:gosec // G304: root の中の、集めたときに確かめたパス
	if err != nil {
		return fmt.Errorf("ファイルを読めません: %s", e.rel)
	}
	defer f.Close()
	fi, err := f.Stat()
	// サイズも集めたときと同じかを確かめる（送る前の上限の確認を、あとから大きくしたファイルで超えないように）。
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, e.info) || fi.Size() != e.info.Size() {
		return fmt.Errorf("集めたあとにファイルが変わりました: %s", e.rel)
	}
	// 持ち主の名前や ID は入れない。
	h := &tar.Header{Typeflag: tar.TypeReg, Name: e.rel, Size: fi.Size(), Mode: 0o644, ModTime: fi.ModTime()}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, fi.Size()); err != nil {
		return fmt.Errorf("集めたあとにファイルが変わりました: %s", e.rel)
	}
	return nil
}

// FormatBytes はバイト数を読みやすい単位で返す。
func FormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n) / unit
	units := []string{"KB", "MB", "GB", "TB"}
	u := units[0]
	for _, next := range units[1:] {
		if v < unit {
			break
		}
		v /= unit
		u = next
	}
	return fmt.Sprintf("%.1f %s", v, u)
}
