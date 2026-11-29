package diagram

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/secretmask"
)

// 部品の一覧の上限。
const (
	maxComponents     = 30
	maxComponentRunes = 80
)

// nodeRe は flowchart の部品の定義（id[ラベル]、id("ラベル")、id[(ラベル)] など）に合う。
// ラベルは、引用符で囲まれていればその中身、囲まれていなければ記号を含まない文字列。
var nodeRe = regexp.MustCompile(`([A-Za-z0-9_][A-Za-z0-9_-]*)\s*(?:\(\[|\[\(|\[\[|\{\{|\(\(|\[|\(|\{)\s*(?:"([^"]+)"|([^"\[\](){}|]+?))\s*(?:\]\)|\)\]|\]\]|\}\}|\)\)|\]|\)|\})`)

var tagRe = regexp.MustCompile(`<[^>]*>`)

// Components は構成図（Mermaid の flowchart）から、部品の呼び名（ラベル）を出てきた順に返す（Issue #38）。
// 呼び名は、認証情報らしい値を伏せてから切り詰めたもの（Issue #165）。
// 検出結果がどの部品にあるかを判定させるときの選択肢に使う。
// flowchart 以外の図（C4、architecture-beta など）は読まず、nil を返す。構文は解釈せず、部品の定義らしい箇所を拾うだけ。
func Components(mermaid string) []string {
	if k := firstKeyword(mermaid); k != "flowchart" && k != "graph" {
		return nil
	}
	var out []string
	seenID := map[string]bool{}
	seenLabel := map[string]bool{}
	for line := range strings.SplitSeq(mermaid, "\n") {
		t := strings.TrimSpace(line)
		// まとまり（subgraph）の名前や、見た目の指定は部品ではない。
		skip := t == "" || strings.HasPrefix(t, "%%")
		for _, kw := range []string{"subgraph", "classDef", "class ", "style ", "linkStyle", "click ", "direction "} {
			skip = skip || strings.HasPrefix(t, kw)
		}
		if skip {
			continue
		}
		for _, m := range nodeRe.FindAllStringSubmatch(t, -1) {
			label := m[2]
			if label == "" {
				label = m[3]
			}
			// 認証情報らしい値は、切り詰める前に伏せる（Issue #165）。アップロードした図のラベルは clean を通っていない。
			label = secretmask.Text(strings.Join(strings.Fields(tagRe.ReplaceAllString(label, " ")), " "))
			if label == "" || seenID[m[1]] || seenLabel[label] {
				continue
			}
			if utf8.RuneCountInString(label) > maxComponentRunes {
				label = string([]rune(label)[:maxComponentRunes])
			}
			seenID[m[1]], seenLabel[label] = true, true
			out = append(out, label)
			if len(out) == maxComponents {
				return out
			}
		}
	}
	return out
}
