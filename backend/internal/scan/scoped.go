package scan

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// ErrInvalidScope は、プロジェクトに保存してあるスキャンの条件を読めないことを表す（Issue #248）。
// 版を上げて検証の規則が変わったときに起こりうる。条件を保存し直せば直る。
var ErrInvalidScope = errors.New("保存してあるスキャンの条件を読めません。スキャンの条件を保存し直してください")

// errNoScopedFiles は、条件に合うファイルが1つもないことを表す（Issue #248。スキャンを失敗にする）。
var errNoScopedFiles = errors.New("スキャンの条件に合うファイルがありません。条件を見直してください")

// uploadDirName はスキャン対象のルートの直下にある、アップロードの展開先の名前（u1 など）。
var uploadDirName = regexp.MustCompile(`^u[0-9]+$`)

// runScope は、プロジェクトのスキャンの条件（store の JSON）を、スキャンに写す形にする（Issue #248）。
func runScope(raw string) (scanscope.Scope, store.RunScope, error) {
	sc, err := scanscope.Decode(raw)
	if err != nil {
		return scanscope.Scope{}, store.RunScope{}, err
	}
	inc, exc := sc.Regexps()
	return sc, store.RunScope{Raw: scanscope.Encode(sc), IncludeRe: inc, ExcludeRe: exc}, nil
}

// buildScopedTree は、projectDir の中の srcRel（スキャン対象のルート）のうち条件 m に合う通常のファイルだけを、
// 同じ相対パスで dstRel に並べる（Issue #248）。並べたファイルの数を返す。dstRel は作り直す。
//
//   - たどる、読む、並べるのはすべて projectDir を根にした os.Root の中で行う。途中でシンボリックリンクに差し替えられても、
//     プロジェクトのワークスペースの外には出ない
//   - ファイルはハードリンクで並べる（同じデータ保存先の中なので、2GB のコピーを避ける）。作れなければコピーする
//   - パスは srcRel の中と同じ（u1/app.py）なので、検出結果のパスと識別子は条件がないときと同じになる
//   - シンボリックリンクはたどらない。通常のファイルとディレクトリ以外は飛ばす。展開のときにすでに除いているが、念のためここでも確かめる
//   - 照合するのは、展開先（uN/）を除いたアップロードの中のパス。ルートの直下の uN 以外のものは使わない
func buildScopedTree(projectDir, srcRel, dstRel string, m *scanscope.Matcher) (int, error) {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	srcRel, dstRel = filepath.ToSlash(srcRel), filepath.ToSlash(dstRel)
	if err := root.RemoveAll(dstRel); err != nil {
		return 0, err
	}
	if err := root.MkdirAll(dstRel, workspace.DirPerm); err != nil {
		return 0, err
	}
	n := 0
	err = fs.WalkDir(root.FS(), srcRel, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == srcRel {
			return nil
		}
		rel := strings.TrimPrefix(p, srcRel+"/")
		parts := strings.SplitN(rel, "/", 2)
		if !uploadDirName.MatchString(parts[0]) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || len(parts) < 2 || !d.Type().IsRegular() {
			return nil
		}
		if !m.Match(parts[1]) {
			return nil
		}
		target := path.Join(dstRel, rel)
		if err := root.MkdirAll(path.Dir(target), workspace.DirPerm); err != nil {
			return err
		}
		if err := root.Link(p, target); err != nil {
			if err := copyInRoot(root, p, target); err != nil {
				return err
			}
		}
		n++
		return nil
	})
	return n, err
}

// copyInRoot は root の中で src を dst に写す。src が通常のファイルでなければ写さない。
func copyInRoot(root *os.Root, src, dst string) error {
	in, err := root.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil {
		return err
	} else if !st.Mode().IsRegular() {
		return errors.New("通常のファイルではない")
	}
	out, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, workspace.FilePerm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
