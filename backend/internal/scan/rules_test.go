package scan

import (
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"
)

// Semgrep は、ルールの message の中のメタ変数（$X など）を、一致したコードに置き換えて出力する。
// message は検出結果の Message に、metadata.title は Title になり、AI 解析、構成図を考慮した判定、
// 外部 AI の送信レベル metadata で AI に渡る。同梱のルールのこの2つにメタ変数があると、
// コードの一部が黙って AI に渡るので、テストで止める（Issue #240）。
var semgrepMetavar = regexp.MustCompile(`\$(\.\.\.)?[A-Z_][A-Z0-9_]*`)

// 調べるキー。行の先頭（ブロック形式）か、{ や , のあと（流れ形式。同梱のルールは metadata をこう書く）にある。
var semgrepTextKey = regexp.MustCompile(`(^\s*(?:-\s+)?|[{,]\s*)(message|title):`)

// 流れ形式の値。エスケープを使わない二重引用符の値か、引用符を使わない値だけを受け付ける。
var semgrepFlowValue = regexp.MustCompile(`^\s*(?:"([^"\\]*)"|([^\s"'\\{}\[\],&*|>!][^"'\\{}\[\],]*?))\s*[,}]`)

func TestSemgrepRuleTextsHaveNoMetavariables(t *testing.T) {
	files := semgrepRuleFiles(t)
	if len(files) == 0 {
		t.Fatal("同梱の Semgrep のルールが見つからない")
	}
	count := map[string]int{}
	for _, name := range files {
		data, err := fs.ReadFile(rulesFS, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range semgrepRuleTexts(t, name, string(data)) {
			count[v.key]++
			if m := semgrepMetavar.FindString(v.text); m != "" {
				t.Errorf("%s:%d: %s にメタ変数 %s がある。一致したコードが検出結果に入り、AI に渡る: %q", name, v.line, v.key, m, v.text)
			}
		}
	}
	// 1つも読めていなければ、読み方が壊れている（確かめたことにならない）。
	for _, key := range []string{"message", "title"} {
		if count[key] == 0 {
			t.Fatalf("同梱の Semgrep のルールから %s を読めなかった", key)
		}
	}
}

// semgrepRuleFiles は、同梱の Semgrep のルールを下のディレクトリまで集める（--config にディレクトリを渡すと、下も読むため）。
func semgrepRuleFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := fs.WalkDir(rulesFS, "rules/semgrep", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := path.Ext(p); !d.IsDir() && (ext == ".yaml" || ext == ".yml") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

type ruleText struct {
	key  string
	line int
	text string
}

// semgrepRuleTexts は message と title の値を取り出す。依存を増やさないよう、YAML のライブラリは使わない。
// そのかわり、書き方を限る。ブロック形式は「1行の、引用符を使わない値」、流れ形式は「エスケープを使わない
// 二重引用符の値か、引用符を使わない値」だけにする。それ以外（複数行、エスケープ、ブロック、アンカーと別名、
// タグ）は、書かれた文字と YAML として読んだ値がずれて読み落としうるので、失敗にする。
// 同梱のルールは自分たちで書くので、この形に合わせられる。
func semgrepRuleTexts(t *testing.T, name, src string) []ruleText {
	t.Helper()
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []ruleText
	for i, l := range lines {
		for _, m := range semgrepTextKey.FindAllStringSubmatchIndex(l, -1) {
			prefix, key, rest := l[m[2]:m[3]], l[m[4]:m[5]], l[m[1]:]
			if strings.ContainsAny(prefix, "{,") {
				v := semgrepFlowValue.FindStringSubmatch(rest)
				if v == nil {
					t.Fatalf("%s:%d: 流れ形式の %s は、エスケープを使わない二重引用符の値か、引用符を使わない値で書く: %q", name, i+1, key, l)
				}
				out = append(out, ruleText{key: key, line: i + 1, text: v[1] + v[2]})
				continue
			}
			value, col := strings.TrimSpace(rest), m[3]
			if value == "" || strings.ContainsAny(value[:1], `"'|>&*!{[`) || strings.Contains(value, `\`) {
				t.Fatalf("%s:%d: %s は1行の、引用符を使わない値で書く（読み落とさないため）: %q", name, i+1, key, l)
			}
			// 続きの行（キーより深く字下げした行）があれば、複数行の値になっている。
			if i+1 < len(lines) {
				next := lines[i+1]
				if strings.TrimSpace(next) != "" && len(next)-len(strings.TrimLeft(next, " \t")) > col {
					t.Fatalf("%s:%d: %s の値が次の行に続いている。1行で書く: %q", name, i+2, key, next)
				}
			}
			out = append(out, ruleText{key: key, line: i + 1, text: value})
		}
	}
	return out
}

func TestSemgrepMetavarPattern(t *testing.T) {
	for _, s := range []string{"$X に値を渡している", "Detected $FUNC call", "$...ARGS", "引数 $ARG_1"} {
		if !semgrepMetavar.MatchString(s) {
			t.Errorf("メタ変数として見つけられない: %q", s)
		}
	}
	for _, s := range []string{"eval / exec に値を渡している。", "料金は $5", "$x"} {
		if semgrepMetavar.MatchString(s) {
			t.Errorf("メタ変数ではないものを見つけた: %q", s)
		}
	}
}
