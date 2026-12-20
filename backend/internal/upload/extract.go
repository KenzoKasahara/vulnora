package upload

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// extractStats は展開の結果。
type extractStats struct {
	Files   int
	Skipped int
	Bytes   int64
}

// extractor はアーカイブを dest の配下にだけ展開する。
//
//   - 絶対パス、".." を含むパス、ドライブ指定、NUL、コロン、制御文字を含む名前は展開しない
//   - シンボリックリンク、ハードリンク、デバイスなどの特殊ファイルは展開しない（要件定義書 v3「入力値検証」）
//   - 展開後の合計サイズとファイル数に上限を設け、超えたら中断する。ヘッダーの申告ではなく実際に書いたバイト数で数える
type extractor struct {
	dest     string
	maxBytes int64
	maxFiles int
	stats    extractStats
}

var errLimit = invalid("展開後のサイズかファイル数が上限（2GB、20万ファイル）を超えました")

// safeRel はアーカイブ内の名前を検証し、dest からの相対パスを返す。使えない名前なら空文字。
func safeRel(name string) string {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00:") {
		return ""
	}
	// 制御文字（改行や ESC）を含む名前は、スキャンツールの出力、レポート、ログの行を崩しうるので展開しない。
	// 制御文字の範囲は、CLI の取り込み（internal/cli の usableName）とそろえる（"\" の扱いはまだ違う）。
	if strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return ""
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == ".." {
			return ""
		}
	}
	clean := path.Clean(n)
	if clean == "." {
		return ""
	}
	rel := filepath.FromSlash(clean)
	if !filepath.IsLocal(rel) {
		return ""
	}
	for _, seg := range strings.Split(clean, "/") {
		if len(seg) > MaxFileNameBytes {
			return ""
		}
	}
	return rel
}

var errNameConflict = invalid("アーカイブ内で同じ名前がファイルとディレクトリの両方に使われています")

func (e *extractor) mkdir(rel string) error {
	return e.mkdirAll(filepath.Join(e.dest, rel))
}

// mkdirAll は展開先のディレクトリを作る。
// アーカイブ内で同じ名前がファイルとディレクトリの両方に使われていると、
// 途中の要素がファイルのためディレクトリを作れない。これは取り込んだファイルの問題なので、
// 内部エラーにせず利用者に見せるエラーで返す（Issue #149）。
// Windows では ERROR_PATH_NOT_FOUND が返るが、errors.Is は ENOTDIR として扱う。
func (e *extractor) mkdirAll(dir string) error {
	err := os.MkdirAll(dir, workspace.DirPerm)
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, fs.ErrExist) {
		return errNameConflict
	}
	return err
}

// writeFile は通常ファイルを1つ書く。既に同名があれば上書きせずスキップする。
func (e *extractor) writeFile(rel string, r io.Reader) error {
	if e.stats.Files >= e.maxFiles {
		return errLimit
	}
	target := filepath.Join(e.dest, rel)
	if err := e.mkdirAll(filepath.Dir(target)); err != nil {
		return err
	}
	// 途中のディレクトリがシンボリックリンクになっていないことを確かめる（自分では作らないが念のため）。
	if err := e.ensureInside(filepath.Dir(target)); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, workspace.FilePerm) //nolint:gosec // G304: rel は safeRel で検証済み、親ディレクトリは ensureInside で確認済み
	if errors.Is(err, fs.ErrExist) {
		e.stats.Skipped++
		return nil
	}
	if err != nil {
		return err
	}
	remaining := e.maxBytes - e.stats.Bytes
	n, copyErr := io.Copy(f, io.LimitReader(r, remaining+1))
	closeErr := f.Close()
	e.stats.Bytes += n
	if n > remaining {
		return errLimit
	}
	if copyErr != nil {
		return invalid("アーカイブが壊れています")
	}
	if closeErr != nil {
		return closeErr
	}
	e.stats.Files++
	return nil
}

func (e *extractor) ensureInside(dir string) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(e.dest)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || !filepath.IsLocal(rel) && rel != "." {
		return fmt.Errorf("展開先の外を指しています")
	}
	return nil
}

// isZipDir は ZIP の項目がディレクトリかを返す。
//
// archive/zip の Mode() は、名前が "/" で終わるかだけでディレクトリを判定する。
// Windows PowerShell 5.1 の Compress-Archive（.NET Framework の ZipFile）のように
// 区切りに "\" を書く ZIP では、ディレクトリの項目が通常ファイルとして読まれ、
// ディレクトリと同じ名前のファイルを作ってしまう（Issue #149）。
// safeRel が "\" を "/" に正規化するのに合わせて、判定をそろえる。
// シンボリックリンクなどの特殊な項目はディレクトリとして扱わず、呼び出し側で飛ばす。
func isZipDir(f *zip.File) bool {
	mode := f.Mode()
	if mode.IsDir() {
		return true
	}
	return mode.IsRegular() && (strings.HasSuffix(f.Name, "/") || strings.HasSuffix(f.Name, `\`))
}

func (e *extractor) zip(src string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return invalid("ZIP ファイルを開けません")
	}
	defer zr.Close()
	for _, f := range zr.File {
		rel := safeRel(f.Name)
		mode := f.Mode()
		switch {
		case rel == "":
			e.stats.Skipped++
		case isZipDir(f):
			if err := e.mkdir(rel); err != nil {
				return err
			}
		case !mode.IsRegular():
			// シンボリックリンクなど
			e.stats.Skipped++
		default:
			rc, err := f.Open()
			if err != nil {
				return invalid("ZIP ファイルが壊れているか、未対応の形式です")
			}
			err = e.writeFile(rel, rc)
			rc.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *extractor) tarGz(src string) error {
	f, err := os.Open(src) //nolint:gosec // G304: src はワークスペース内に保存したアップロード
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return invalid("gzip ファイルを開けません")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return invalid("tar.gz ファイルが壊れています")
		}
		rel := safeRel(h.Name)
		switch {
		case rel == "":
			e.stats.Skipped++
		case h.Typeflag == tar.TypeDir:
			if err := e.mkdir(rel); err != nil {
				return err
			}
		case h.Typeflag == tar.TypeReg:
			if err := e.writeFile(rel, tr); err != nil {
				return err
			}
		default:
			// シンボリックリンク、ハードリンク、デバイス、PAX の拡張ヘッダー以外の特殊エントリ
			e.stats.Skipped++
		}
	}
}
