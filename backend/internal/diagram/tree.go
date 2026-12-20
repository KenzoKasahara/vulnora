package diagram

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
)

// 読み取りの上限。大きなリポジトリでも時間とメモリを使いすぎないようにする。
const (
	maxWalkEntries = 200_000 // たどるファイルとディレクトリの数
	maxFileBytes   = 1 << 20 // 1ファイルの大きさ。これより大きいファイルは読まない
	maxListed      = 2_000   // 種類ごとに覚えておくファイルの数
)

// skipDirs は中を見ないディレクトリ。依存ライブラリやビルドの成果物で、対象のシステムの構成を表さない。
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".terraform": true,
	"dist": true, "build": true, "target": true, ".venv": true, "venv": true, "__pycache__": true,
}

// tree はスキャン対象から拾った、構成図に関係するファイルの一覧。パスは対象のルートからの相対（/ 区切り）。
type tree struct {
	fsys     fs.FS
	markdown []string // .md、.mmd
	compose  []string // Docker Compose
	yaml     []string // そのほかの YAML（Kubernetes のマニフェストの候補）
	tf       []string // Terraform
	deps     []string // 依存関係のファイル（go.mod、package.json など）
}

// openTree は dir の下をたどる。dir が無ければ空の一覧を返す。
// os.Root を使うので、dir の外を指すパスやシンボリックリンクは読めない。
// ctx が終わったら（要求を送った側が接続を切ったら）、たどる途中でも打ち切り、ctx のエラーを返す（Issue #406）。
func openTree(ctx context.Context, dir string) (*tree, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	t := &tree{fsys: root.FS()}
	n := 0
	err = fs.WalkDir(t.fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			// 読めない場所は飛ばす（途中で消えたファイルなど）。
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		n++
		if n > maxWalkEntries {
			return fs.SkipAll
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		t.add(p)
		return nil
	})
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	for _, list := range []*[]string{&t.markdown, &t.compose, &t.yaml, &t.tf, &t.deps} {
		sort.Strings(*list)
	}
	return t, func() { _ = root.Close() }, nil
}

func (t *tree) add(p string) {
	base := strings.ToLower(path.Base(p))
	ext := path.Ext(base)
	push := func(list *[]string) {
		if len(*list) < maxListed {
			*list = append(*list, p)
		}
	}
	switch {
	case ext == ".md" || ext == ".mmd":
		push(&t.markdown)
	case ext == ".yml" || ext == ".yaml":
		if strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose") {
			push(&t.compose)
		} else {
			push(&t.yaml)
		}
	case ext == ".tf":
		push(&t.tf)
	case depEcosystem(base) != "":
		push(&t.deps)
	}
}

// read はファイルを読む。大きすぎるファイル、読めないファイル、UTF-8 でないファイルは ok=false。
func (t *tree) read(p string) (string, bool) {
	f, err := t.fsys.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxFileBytes {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || len(b) > maxFileBytes {
		return "", false
	}
	s := string(b)
	if strings.ContainsRune(s, 0) {
		return "", false
	}
	return strings.ReplaceAll(s, "\r\n", "\n"), true
}
