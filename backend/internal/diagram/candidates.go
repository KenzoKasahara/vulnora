package diagram

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strconv"
	"strings"
)

// 候補探しの上限。
const (
	maxCandidates     = 20
	maxCandidateFiles = 300 // 中身を読む Markdown の数
)

// Candidate はリポジトリにあった構成図の候補。
type Candidate struct {
	// Key は候補を選ぶときに使う識別子。パスと中身から作る。利用者の入力からパスを組み立てないために使う。
	Key string `json:"key"`
	// Path は図があったファイルのパス（スキャン対象のルートからの相対）。
	Path string `json:"path"`
	// Index はファイルの中で何番目の Mermaid のブロックか（1 始まり）。
	Index int `json:"index"`
	// Mermaid は、認証情報らしい値を Mask で伏せたあとの図（Issue #412）。
	Mermaid string `json:"mermaid"`
}

// candidateRank はファイルが構成図らしい順に小さい値を返す。
func candidateRank(p string) int {
	lower := strings.ToLower(p)
	base := path.Base(lower)
	for _, w := range []string{"architecture", "arch", "構成", "system", "infra", "design"} {
		if strings.Contains(base, w) {
			return 0
		}
	}
	switch {
	case strings.HasPrefix(base, "readme"):
		return 1
	case strings.Contains(lower, "docs/") || strings.Contains(lower, "doc/"):
		return 2
	default:
		return 3
	}
}

// FindCandidates は dir の下の .md と .mmd から、構成図として読める Mermaid を探す。
// 構成図らしい名前のファイル、README、docs の下の順に並べ、上限までを返す。返す図は Mask で伏せたあとのもの（Issue #412）。
// ctx が終わったら（要求を送った側が接続を切ったら）、たどる途中やファイルを読む前に打ち切り、ctx のエラーを返す（Issue #406）。
func FindCandidates(ctx context.Context, dir string) ([]Candidate, error) {
	t, closeTree, err := openTree(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer closeTree()

	files := append([]string(nil), t.markdown...)
	sort.SliceStable(files, func(i, j int) bool {
		ri, rj := candidateRank(files[i]), candidateRank(files[j])
		if ri != rj {
			return ri < rj
		}
		// 浅い場所にあるファイルを先にする。
		return strings.Count(files[i], "/") < strings.Count(files[j], "/")
	})
	if len(files) > maxCandidateFiles {
		files = files[:maxCandidateFiles]
	}

	out := []Candidate{}
	for _, p := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		body, ok := t.read(p)
		if !ok {
			continue
		}
		blocks := []string{body}
		if strings.ToLower(path.Ext(p)) == ".md" {
			blocks = extractBlocks(body)
		}
		for i, b := range blocks {
			text, err := Normalize(b)
			if err != nil {
				continue
			}
			// 返す図は伏せたあとのもの。伏せる前の図をこのパッケージの外に出さず、呼び出し側がメモリに持っても
			// シークレットの生値が残らないようにする（Issue #412。要件定義書 8章のキャッシュの条件）。
			// key も伏せたあとの中身から作る。伏せる前の中身から作ると、MASKED の場所に候補の値を入れて
			// ハッシュを比べ、弱いパスワードを当てられるため（Issue #183）。
			masked := Mask(text)
			out = append(out, Candidate{Key: candidateKey(p, i+1, masked), Path: p, Index: i + 1, Mermaid: masked})
			if len(out) == maxCandidates {
				return out, nil
			}
		}
	}
	return out, nil
}

func candidateKey(p string, index int, text string) string {
	h := sha256.New()
	h.Write([]byte(p))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(index)))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))[:32]
}
