package diagram

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/KenzoKasahara/vulnora/backend/internal/secretmask"
)

// 図の大きさの上限。これを超えた分は省き、省いた数を図に書く。
const (
	maxNodes     = 40
	maxEdges     = 80
	maxLabelRune = 60
)

// 部品の種類。図の形を決める。
const (
	kindUser     = "user"     // 利用者や外部からのアクセス
	kindEntry    = "entry"    // 外部からの入口（ロードバランサー、リバースプロキシ、Ingress）
	kindApp      = "app"      // アプリケーション
	kindDB       = "db"       // データベース
	kindCache    = "cache"    // キャッシュ
	kindQueue    = "queue"    // キュー、メッセージング
	kindStorage  = "storage"  // ストレージ
	kindExternal = "external" // 外部のサービス
)

type node struct {
	label  string
	detail string
	kind   string
}

type edge struct {
	from, to int
	label    string
}

// graph は構成図のもとになる部品とつながり。
type graph struct {
	nodes   []node
	byKey   map[string]int
	edges   []edge
	seen    map[[2]int]bool
	dropped int // 上限を超えて省いた部品の数
}

func newGraph() *graph {
	return &graph{byKey: map[string]int{}, seen: map[[2]int]bool{}}
}

// add は部品を足して番号を返す。同じ key の部品があればその番号を返す。上限を超えたら -1。
func (g *graph) add(key, label, detail, kind string) int {
	if i, ok := g.byKey[key]; ok {
		return i
	}
	if len(g.nodes) >= maxNodes {
		g.dropped++
		return -1
	}
	// label と detail は読み取った本文の部分文字列のことがあるので、写して持つ（本文を最後まで持ち続けないように。Issue #360）。
	g.nodes = append(g.nodes, node{label: strings.Clone(label), detail: strings.Clone(detail), kind: kind})
	g.byKey[key] = len(g.nodes) - 1
	return len(g.nodes) - 1
}

// find は key の部品の番号を返す。無ければ -1。
func (g *graph) find(key string) int {
	if i, ok := g.byKey[key]; ok {
		return i
	}
	return -1
}

// user は「利用者・外部」の部品の番号を返す。
func (g *graph) user() int {
	return g.add("user", "利用者・外部", "", kindUser)
}

// link は from から to へのつながりを足す。どちらかが無い（-1）、自分自身、重複は無視する。
func (g *graph) link(from, to int, label string) {
	if from < 0 || to < 0 || from == to || g.seen[[2]int{from, to}] || len(g.edges) >= maxEdges {
		return
	}
	g.seen[[2]int{from, to}] = true
	g.edges = append(g.edges, edge{from: from, to: to, label: label})
}

// components は「利用者・外部」を除いた部品の数を返す。
func (g *graph) components() int {
	n := len(g.nodes)
	if g.find("user") >= 0 {
		n--
	}
	return n
}

// render は Mermaid の flowchart を返す。notes は先頭にコメント（%%）として書く。
func (g *graph) render(notes ...string) string {
	var b strings.Builder
	for _, n := range notes {
		b.WriteString("%% " + clean(n, 200) + "\n")
	}
	b.WriteString("flowchart LR\n")
	for i, n := range g.nodes {
		label := clean(n.label, maxLabelRune)
		if d := clean(n.detail, maxLabelRune); d != "" {
			label += "<br/>" + d
		}
		open, closing := "[", "]"
		switch n.kind {
		case kindUser:
			open, closing = "([", "])"
		case kindEntry:
			open, closing = "{{", "}}"
		case kindDB, kindCache, kindStorage:
			open, closing = "[(", ")]"
		case kindQueue:
			open, closing = "[[", "]]"
		case kindExternal:
			open, closing = "(", ")"
		}
		fmt.Fprintf(&b, "    n%d%s\"%s\"%s\n", i, open, label, closing)
	}
	if g.dropped > 0 {
		fmt.Fprintf(&b, "    more[\"ほか %d 件は省略\"]\n", g.dropped)
	}
	for _, e := range g.edges {
		if l := clean(e.label, 30); l != "" {
			fmt.Fprintf(&b, "    n%d -->|\"%s\"| n%d\n", e.from, l, e.to)
		} else {
			fmt.Fprintf(&b, "    n%d --> n%d\n", e.from, e.to)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// clean はリポジトリから拾った文字列を、Mermaid のラベルに入れてよい形にする。
// 文字、数字、一部の記号だけを残し、Mermaid や HTML で意味を持つ文字（引用符、山かっこ、# など）は空白にする。
// 認証情報らしい値は、切り詰めと記号の置き換えの前に伏せる。値の途中で切れると形式に一致しなくなるため（Issue #165）。
func clean(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, c := range secretmask.Text(s) {
		if n >= maxRunes {
			b.WriteString("…")
			break
		}
		switch {
		case unicode.IsLetter(c), unicode.IsDigit(c), strings.ContainsRune(" -_./:,()@+=、。・（）", c):
			b.WriteRune(c)
		default:
			b.WriteRune(' ')
		}
		n++
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// knownImages はイメージ名やサービス名に含まれる語から、部品の種類を決める表。
var knownImages = []struct {
	word, kind string
}{
	{"postgres", kindDB},
	{"mysql", kindDB},
	{"mariadb", kindDB},
	{"mongo", kindDB},
	{"mssql", kindDB},
	{"elasticsearch", kindDB},
	{"opensearch", kindDB},
	{"redis", kindCache},
	{"valkey", kindCache},
	{"memcached", kindCache},
	{"rabbitmq", kindQueue},
	{"kafka", kindQueue},
	{"minio", kindStorage},
	{"nginx", kindEntry},
	{"traefik", kindEntry},
	{"haproxy", kindEntry},
	{"caddy", kindEntry},
	{"envoy", kindEntry},
}

// kindOf は候補の文字列（イメージ名、サービス名の順）から部品の種類を決める。分からなければアプリ。
func kindOf(candidates ...string) string {
	for _, c := range candidates {
		lower := strings.ToLower(c)
		for _, k := range knownImages {
			if strings.Contains(lower, k.word) {
				return k.kind
			}
		}
	}
	return kindApp
}
