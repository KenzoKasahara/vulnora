// Package scanscope は、スキャンの対象を絞る条件（パスのパターンと動かすツール）の検証、保存の形、照合を扱う（Issue #248）。
//
// パターンは、各アップロードの展開先（u1/、u2/…）の中の、ルートからのパスで書く。版を置き換えると番号が変わるため、uN/ は書かない。
// `*` は `/` をまたがない任意の文字列、`**` は任意の深さのディレクトリ、`?` は `/` 以外の1文字、末尾の `/` はそのディレクトリの下の全部。
// `/` のないパターンをどの階層にも当てる扱い（gitignore の流儀）はしない。どこでも当てたいときは `**/name` と書く。
//
// 照合は正規表現に変換して行う。同じ正規表現を、ファイルを選ぶとき（Go）と差分の SQL（PostgreSQL の `~`）の両方で使うので、
// 変換の結果は、両方で意味が同じ構文（^、$、[^/]、.*、(?: | )?、\ でエスケープした記号）だけにする。
// PostgreSQL の . は改行にも当たるので、Go では (?s) を付けてそろえる（取り込みは改行を含むファイル名も通すため）。
//
// このパッケージは、ほかの internal パッケージに依存しない。
package scanscope

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ツールの種別。scan パッケージの Category と同じ値。
const (
	ToolSAST    = "sast"
	ToolSCA     = "sca"
	ToolIaC     = "iac"
	ToolSecrets = "secrets"
)

// AllTools は選べるツールの種別を、表示と保存の順に並べたもの。
var AllTools = []string{ToolSAST, ToolSCA, ToolIaC, ToolSecrets}

// 上限。
const (
	MaxPatterns     = 50  // include と exclude のそれぞれの個数
	MaxPatternBytes = 200 // パターン1つの長さ
)

// Scope はスキャンの対象を絞る条件。
type Scope struct {
	// Include が空なら全部を対象にする。Exclude は Include より優先する。
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
	// Tools は動かすツールの種別（AllTools の部分集合）。Secrets は外せない（ToolSecrets を必ず含む）。
	Tools []string `json:"tools"`
}

// Default は条件を置いていない状態（全部のファイルを、全部のツールでスキャンする）。
func Default() Scope {
	return Scope{Include: []string{}, Exclude: []string{}, Tools: slices.Clone(AllTools)}
}

// IsDefault は、条件を置いていない状態と同じなら true を返す。
func (s Scope) IsDefault() bool {
	return len(s.Include) == 0 && len(s.Exclude) == 0 && slices.Equal(s.Tools, AllTools)
}

// HasPaths は、パスの条件があれば true を返す。
func (s Scope) HasPaths() bool { return len(s.Include) > 0 || len(s.Exclude) > 0 }

// HasTool は、種別 tool のツールを動かすなら true を返す。
func (s Scope) HasTool(tool string) bool { return slices.Contains(s.Tools, tool) }

// Normalize は条件を検証し、保存の形にそろえて返す。不正なら利用者向けの理由を返す。
// ツールは AllTools の順に並べ直す。パターンは書かれたまま残す（重複は1つにまとめる）。
func Normalize(s Scope) (Scope, string) {
	include, msg := normalizePatterns("include", s.Include)
	if msg != "" {
		return Scope{}, msg
	}
	exclude, msg := normalizePatterns("exclude", s.Exclude)
	if msg != "" {
		return Scope{}, msg
	}
	if len(s.Tools) == 0 {
		return Scope{}, "ツールを1つ以上選んでください"
	}
	// Secrets の検出行は、AI に渡すコードのシークレットを伏せるのにも使う（要件 9.2）。外すと伏せる処理が弱くなるので、外させない。
	// パスの条件は Secrets にも効く（2026-11-27 に利用者が決定、#248）。
	if !slices.Contains(s.Tools, ToolSecrets) {
		return Scope{}, "Secrets（シークレットの検出）は外せません。AI に渡すコードのシークレットを伏せるのにも使うためです"
	}
	tools := make([]string, 0, len(AllTools))
	for _, t := range s.Tools {
		if !slices.Contains(AllTools, t) {
			return Scope{}, "ツールは " + strings.Join(AllTools, "、") + " から選んでください"
		}
	}
	for _, t := range AllTools {
		if slices.Contains(s.Tools, t) {
			tools = append(tools, t)
		}
	}
	return Scope{Include: include, Exclude: exclude, Tools: tools}, ""
}

func normalizePatterns(field string, ps []string) ([]string, string) {
	if len(ps) > MaxPatterns {
		return nil, fmt.Sprintf("%s のパターンは %d 個までです", field, MaxPatterns)
	}
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		if msg := validatePattern(p); msg != "" {
			return nil, field + " のパターン: " + msg
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, ""
}

// forbidden はパターンに使えない文字。! は否定、[] と {} は文字クラスと選択、\ はエスケープ（Windows の区切りとの取り違えも防ぐ）。
const forbidden = `!\[]{}`

func validatePattern(p string) string {
	switch {
	case p == "":
		return "空のパターンは使えません"
	case len(p) > MaxPatternBytes:
		return fmt.Sprintf("1つ %d バイトまでです", MaxPatternBytes)
	case !utf8.ValidString(p):
		return "文字コードが不正です"
	case strings.TrimSpace(p) != p:
		return "前後に空白を入れないでください"
	case strings.HasPrefix(p, "/"):
		return "/ で始めず、アップロードのルートからのパスで書いてください"
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return "制御文字は使えません"
		}
		// 見た目と中身が違って見える文字（文字の向きを変える U+202E、幅のない U+200B などの書式文字と、行・段落の区切り）。
		// 画面、CLI、レポートで、実際とは違うパターンに見せられるため拒否する（2026-11-27 の利用者の決定。#248）。
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "見えない文字や、文字の向きを変える文字は使えません"
		}
		if strings.ContainsRune(forbidden, r) {
			return "! [ ] { } \\ は使えません"
		}
	}
	segs := strings.Split(strings.TrimSuffix(p, "/"), "/")
	for i, seg := range segs {
		switch {
		case seg == "":
			return "空の要素（//）は使えません"
		case seg == "." || seg == "..":
			return ". と .. の要素は使えません"
		case seg == "**" && i > 0 && segs[i-1] == "**":
			return "**/** は ** と書いてください"
		}
	}
	return ""
}

// Encode は条件を保存の形（JSON）にする。条件を置いていない状態は空の文字列にする。
// s は Normalize を通したものを渡すこと。
func Encode(s Scope) string {
	if s.IsDefault() {
		return ""
	}
	b, err := json.Marshal(s)
	if err != nil {
		// []string だけの構造体なので失敗しない。
		panic(err)
	}
	return string(b)
}

// Decode は保存の形から条件を読む。空の文字列は条件を置いていない状態。
// 保存したあとに検証の規則が変わっても読めなくならないよう、ここでも Normalize を通し、通らなければエラーにする。
func Decode(raw string) (Scope, error) {
	if raw == "" {
		return Default(), nil
	}
	var s Scope
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return Scope{}, fmt.Errorf("スキャンの条件を読めません: %w", err)
	}
	n, msg := Normalize(s)
	if msg != "" {
		return Scope{}, fmt.Errorf("スキャンの条件が不正です: %s", msg)
	}
	return n, nil
}

// Summary は監査ログに残す要約。パターンの文字列は顧客の情報を含みうるので、件数だけにする。
func (s Scope) Summary() string {
	return fmt.Sprintf("include=%d,exclude=%d,tools=%s", len(s.Include), len(s.Exclude), strings.Join(s.Tools, ","))
}

// Regexps は Include と Exclude を、それぞれ1つの正規表現にして返す。空のときは空の文字列を返す。
// どちらも、アップロードの中のパス（uN/ を除いたもの）全体に当てる（^ と $ で囲む）。
func (s Scope) Regexps() (include, exclude string) {
	return joinPatterns(s.Include), joinPatterns(s.Exclude)
}

func joinPatterns(ps []string) string {
	if len(ps) == 0 {
		return ""
	}
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = patternRegexp(p)
	}
	return "^(?:" + strings.Join(parts, "|") + ")$"
}

// patternRegexp はパターン1つを、^ と $ のない正規表現にする。
func patternRegexp(p string) string {
	if strings.HasSuffix(p, "/") {
		p += "**"
	}
	segs := strings.Split(p, "/")
	var b strings.Builder
	sep := false // 次の要素の前に / を置くか
	for i, seg := range segs {
		last := i == len(segs)-1
		if seg == "**" {
			switch {
			case last && sep:
				b.WriteString("/.*")
			case last:
				b.WriteString(".*")
			case sep:
				b.WriteString("/(?:.*/)?")
			default:
				b.WriteString("(?:.*/)?")
			}
			sep = false
			continue
		}
		if sep {
			b.WriteByte('/')
		}
		for _, r := range seg {
			switch r {
			case '*':
				b.WriteString("[^/]*")
			case '?':
				b.WriteString("[^/]")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		sep = true
	}
	return b.String()
}

// goFlags は Go の正規表現にだけ付けるフラグ。. を改行にも当て、PostgreSQL の ~ と同じ意味にする。
const goFlags = "(?s)"

// Matcher はパスが条件の中にあるかを判定する。
type Matcher struct {
	include, exclude *regexp.Regexp
}

// NewMatcher は s のパスの条件で判定する Matcher を作る。s は Normalize を通したものを渡すこと。
func NewMatcher(s Scope) (*Matcher, error) {
	return NewMatcherFromRegexps(s.Regexps())
}

// NewMatcherFromRegexps は、Regexps が作った正規表現（空ならその側の条件なし）で判定する Matcher を作る。
// スキャンに写した正規表現をそのまま使い、差分の SQL と同じ正規表現でファイルを選ぶために使う。
func NewMatcherFromRegexps(inc, exc string) (*Matcher, error) {
	m := &Matcher{}
	var err error
	if inc != "" {
		if m.include, err = regexp.Compile(goFlags + inc); err != nil {
			return nil, err
		}
	}
	if exc != "" {
		if m.exclude, err = regexp.Compile(goFlags + exc); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Match は、アップロードの中のパス（uN/ を除いた、/ 区切りのもの）が条件の中にあれば true を返す。
func (m *Matcher) Match(rel string) bool {
	if m.include != nil && !m.include.MatchString(rel) {
		return false
	}
	return m.exclude == nil || !m.exclude.MatchString(rel)
}
