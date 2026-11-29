package ai

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 登録した文書のうち、AI に渡す箇所の上限（Issue #63）。
//
// 検証機の Ollama は実行時の文脈の長さが 8,192 トークン（入力と出力の合計）で、超えると黙って切り捨てられる（Issue #62）。
// いまの解析の入力（システム指示、検出結果、前後30行のコード）と出力の余裕を引いて、文書には 3,000 文字を回す。
// 日本語の文は、検証機の gemma4:e4b で約 1.2 文字が 1 トークンだった。
const (
	maxDocRunes         = 3000 // 1回の解析で文書に回す文字数の合計
	maxSectionRunes     = 1200 // 1つの箇所の文字数。長い節は行の区切りで分ける
	maxDocSections      = 6    // 1回の解析で渡す箇所の数
	maxDocLineRunes     = 300  // 1行の文字数。長い行は切り詰める
	minSectionScore     = 2    // これ未満の箇所は関係が薄いとみなして渡さない
	weightStrong        = 3    // CVE、パッケージ名、ファイル名
	weightMedium        = 2    // ディレクトリ名、ファイル名の拡張子を除いた部分
	weightWeak          = 1    // ルール ID とタイトルの語
	minWeakTermRunes    = 3
	minMediumTermRunes  = 4
	codeTermLinesBefore = 3 // 検出行の何行前までの識別子を語にするか（関数の定義の行を拾うため）
)

// docSection は文書の1つの箇所（見出しで区切った節、または段落）。
type docSection struct {
	DocumentID int64
	Name       string
	Heading    string
	StartLine  int
	EndLine    int
	Text       string
	order      int // 文書の並びと行の順。同じ点数のときの並べ方に使う
}

// docInput は AI に渡す文書の箇所。
type docInput struct {
	Name      string `json:"name"`
	Heading   string `json:"heading,omitempty"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Text      string `json:"text"`
}

var mdHeading = regexp.MustCompile(`^#{1,6}\s+(.+?)\s*#*\s*$`)

// splitSections は文書を箇所に分ける。Markdown は見出しで、テキストは空行（段落）で区切り、
// 長い箇所は行の区切りで maxSectionRunes までに分ける。行番号は 1 から数える。本文はマスクしてから分ける。
func splitSections(d store.Document, order *int) []docSection {
	var out []docSection
	// 切り詰める前に、行ごとにマスクする（Issue #157）。切り詰めで値の途中が切れると、形式に一致しなくなり伏せられないため。
	// maskCode は行の数を変えないので、行番号はそのまま使える。複数行の秘密鍵のブロックも伏せる。
	lines := maskCode(strings.Split(d.Body, "\n"), 1, nil)
	md := d.Format == "md"
	heading := ""
	inFence := false
	var cur []string
	start := 0
	runes := 0
	flush := func(end int) {
		text := strings.TrimSpace(strings.Join(cur, "\n"))
		if text != "" {
			*order++
			out = append(out, docSection{DocumentID: d.ID, Name: d.Name, Heading: heading, StartLine: start, EndLine: end, Text: text, order: *order})
		}
		cur, runes = nil, 0
	}
	for i, line := range lines {
		n := i + 1
		line = truncateRunes(strings.TrimRight(line, " \t"), maxDocLineRunes)
		t := strings.TrimSpace(line)
		if md && (strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~")) {
			inFence = !inFence
		}
		switch {
		case md && !inFence && mdHeading.MatchString(t):
			flush(n - 1)
			heading = truncateRunes(mdHeading.FindStringSubmatch(t)[1], 100)
		case !md && t == "":
			flush(n - 1)
			continue
		}
		r := utf8.RuneCountInString(line) + 1
		if len(cur) > 0 && runes+r > maxSectionRunes {
			flush(n - 1)
		}
		if len(cur) == 0 {
			if t == "" {
				continue
			}
			start = n
		}
		cur = append(cur, line)
		runes += r
	}
	flush(len(lines))
	return out
}

// docTerm は検出結果から取り出した、文書と突き合わせる語。
type docTerm struct {
	word   string // 小文字
	weight int
}

// genericWords は、どの文書にも出やすく、関係の手がかりにならない語。
var genericWords = map[string]bool{
	"src": true, "lib": true, "app": true, "main": true, "index": true, "test": true, "tests": true, "internal": true, "pkg": true,
	"cmd": true, "util": true, "utils": true, "common": true, "config": true, "build": true, "dist": true, "vendor": true, "node_modules": true,
	"the": true, "and": true, "for": true, "with": true, "from": true, "this": true, "that": true, "are": true, "not": true, "use": true,
	"used": true, "using": true, "uses": true, "should": true, "detected": true, "found": true, "possible": true, "potential": true,
	"may": true, "can": true, "could": true, "via": true, "has": true, "have": true, "been": true, "into": true, "when": true,
	"data": true, "file": true, "files": true, "code": true, "value": true, "values": true, "security": true, "issue": true,
	"vulnerability": true, "vulnerable": true, "rule": true, "rules": true, "check": true, "checks": true, "ensure": true,
	"enabled": true, "disabled": true, "default": true, "version": true, "versions": true, "package": true, "before": true,
	"after": true, "allow": true, "allows": true, "missing": true, "insecure": true, "generic": true, "javascript": true,
	"python": true, "lang": true, "audit": true, "semgrep": true, "trivy": true, "checkov": true, "gitleaks": true,
}

var termSplit = regexp.MustCompile(`[^a-z0-9_]+`)

var identifier = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// codeKeywords は、コードによく出て関係の手がかりにならない識別子（言語の予約語や組み込みの名前）。
var codeKeywords = map[string]bool{
	"def": true, "return": true, "import": true, "class": true, "self": true, "none": true, "true": true, "false": true, "null": true,
	"func": true, "function": true, "const": true, "var": true, "let": true, "async": true, "await": true, "public": true, "private": true,
	"static": true, "void": true, "string": true, "else": true, "elif": true, "while": true, "print": true, "printf": true, "require": true,
	"module": true, "exports": true, "this": true, "new": true, "err": true, "error": true, "nil": true, "args": true, "kwargs": true,
	"result": true, "results": true, "res": true, "req": true, "request": true, "response": true, "throw": true, "catch": true, "try": true,
	"except": true, "raise": true, "lambda": true, "yield": true, "package": true, "struct": true, "interface": true, "type": true,
	"defer": true, "range": true, "len": true, "str": true, "int": true, "float": true, "bool": true, "list": true, "dict": true,
	"masked": true,
}

// findingTerms は検出結果から、文書と突き合わせる語を取り出す。同じ語は重みの大きいほうを残す。
// snip があれば、検出行とその数行前（関数の定義など）の識別子も語にする。snip はマスク済みのもの。
func findingTerms(f store.Finding, snip *Snippet) []docTerm {
	best := map[string]int{}
	add := func(w string, weight, minRunes int) {
		w = strings.ToLower(strings.TrimSpace(w))
		if utf8.RuneCountInString(w) < minRunes || genericWords[w] {
			return
		}
		if weight > best[w] {
			best[w] = weight
		}
	}
	add(f.CVEID, weightStrong, 5)
	add(f.PackageName, weightStrong, minWeakTermRunes)
	if f.FilePath != "" {
		p := strings.ToLower(f.FilePath)
		// 先頭のアップロードごとのディレクトリ（u<ID>/）は文書に出てこないので外す。
		if i := strings.IndexByte(p, '/'); i > 0 && p[0] == 'u' && strings.Trim(p[1:i], "0123456789") == "" {
			p = p[i+1:]
		}
		base := path.Base(p)
		add(base, weightStrong, minMediumTermRunes)
		add(strings.TrimSuffix(base, path.Ext(base)), weightMedium, minMediumTermRunes)
		dir := path.Dir(p)
		if dir != "." {
			add(dir, weightStrong, minMediumTermRunes)
			for _, seg := range strings.Split(dir, "/") {
				add(seg, weightMedium, minMediumTermRunes)
			}
		}
	}
	for _, s := range []string{f.RuleID, f.Title} {
		for _, w := range termSplit.Split(strings.ToLower(s), -1) {
			add(w, weightWeak, minWeakTermRunes)
		}
	}
	if snip != nil && f.StartLine != nil {
		end := *f.StartLine
		if f.EndLine != nil && *f.EndLine > end {
			end = *f.EndLine
		}
		for n := *f.StartLine - codeTermLinesBefore; n <= end; n++ {
			i := n - snip.StartLine
			if i < 0 || i >= len(snip.Lines) {
				continue
			}
			for _, w := range identifier.FindAllString(snip.Lines[i], -1) {
				if lw := strings.ToLower(w); !codeKeywords[lw] {
					add(lw, weightMedium, minMediumTermRunes)
				}
			}
		}
	}
	out := make([]docTerm, 0, len(best))
	for w, weight := range best {
		out = append(out, docTerm{word: w, weight: weight})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].word < out[j].word })
	return out
}

// containsWord は text（小文字）に word が、英数字の途中ではない位置で現れるかを返す。
// 日本語の文の中に英単語が続けて書かれていても一致する。
func containsWord(text, word string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], word)
		if j < 0 {
			return false
		}
		at := i + j
		end := at + len(word)
		if (at == 0 || !isWordByte(text[at-1])) && (end == len(text) || !isWordByte(text[end])) {
			return true
		}
		i = at + 1
	}
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func scoreSection(s docSection, terms []docTerm) int {
	text := strings.ToLower(s.Heading + "\n" + s.Text)
	score := 0
	for _, t := range terms {
		if containsWord(text, t.word) {
			score += t.weight
		}
	}
	return score
}

// selectDocuments は、AI 解析に使う文書から、検出結果に関係する箇所を選ぶ。
// 一致が少ない箇所は渡さず、合計 maxDocRunes 文字、maxDocSections 箇所までにする。文字列はマスクしてから入れる。
// 返す箇所は文書と行の順に並べる。
func selectDocuments(f store.Finding, snip *Snippet, docs []store.Document) ([]docInput, []store.DocumentRef) {
	terms := findingTerms(f, snip)
	if len(terms) == 0 || len(docs) == 0 {
		return nil, nil
	}
	type scored struct {
		docSection
		score int
	}
	var cands []scored
	order := 0
	for _, d := range docs {
		for _, s := range splitSections(d, &order) {
			if sc := scoreSection(s, terms); sc >= minSectionScore {
				cands = append(cands, scored{s, sc})
			}
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].order < cands[j].order
	})
	var picked []docSection
	total := 0
	for _, c := range cands {
		if len(picked) == maxDocSections {
			break
		}
		n := utf8.RuneCountInString(c.Text)
		if total+n > maxDocRunes {
			continue
		}
		picked = append(picked, c.docSection)
		total += n
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].order < picked[j].order })
	inputs := make([]docInput, 0, len(picked))
	refs := make([]store.DocumentRef, 0, len(picked))
	for _, s := range picked {
		inputs = append(inputs, docInput{Name: s.Name, Heading: MaskText(s.Heading), StartLine: s.StartLine, EndLine: s.EndLine, Text: MaskText(s.Text)})
		refs = append(refs, store.DocumentRef{DocumentID: s.DocumentID, Name: s.Name, Heading: MaskText(s.Heading), StartLine: s.StartLine, EndLine: s.EndLine})
	}
	return inputs, refs
}
