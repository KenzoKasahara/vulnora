package scanscope

import (
	"slices"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	all := AllTools
	many := make([]string, MaxPatterns+1)
	for i := range many {
		many[i] = "d" + strings.Repeat("x", i)
	}
	tests := []struct {
		name    string
		in      Scope
		want    Scope
		wantErr string
	}{
		{"既定", Scope{Tools: all}, Default(), ""},
		{"ツールを並べ直す", Scope{Tools: []string{"secrets", "sast"}}, Scope{Include: []string{}, Exclude: []string{}, Tools: []string{"sast", "secrets"}}, ""},
		{"ツールの重複はまとめる", Scope{Tools: []string{"secrets", "sca", "sca"}}, Scope{Include: []string{}, Exclude: []string{}, Tools: []string{"sca", "secrets"}}, ""},
		{"Secrets だけ", Scope{Tools: []string{"secrets"}}, Scope{Include: []string{}, Exclude: []string{}, Tools: []string{"secrets"}}, ""},
		{"パターンの重複はまとめる", Scope{Include: []string{"src/", "src/"}, Tools: all}, Scope{Include: []string{"src/"}, Exclude: []string{}, Tools: all}, ""},
		{"使える書き方", Scope{Include: []string{"src/**", "**/*.go", "a?b/c.txt", "日本語/設定.yaml", "a b/c"}, Exclude: []string{"**/testdata/"}, Tools: all},
			Scope{Include: []string{"src/**", "**/*.go", "a?b/c.txt", "日本語/設定.yaml", "a b/c"}, Exclude: []string{"**/testdata/"}, Tools: all}, ""},
		{"上限ちょうどの長さ", Scope{Include: []string{strings.Repeat("a", MaxPatternBytes)}, Tools: all},
			Scope{Include: []string{strings.Repeat("a", MaxPatternBytes)}, Exclude: []string{}, Tools: all}, ""},
		{"上限ちょうどの個数", Scope{Exclude: many[:MaxPatterns], Tools: all}, Scope{Include: []string{}, Exclude: many[:MaxPatterns], Tools: all}, ""},

		{"ツールなし", Scope{}, Scope{}, "ツールを1つ以上"},
		{"知らないツール", Scope{Tools: []string{"dast", "secrets"}}, Scope{}, "ツールは"},
		{"Secrets を外す", Scope{Tools: []string{"sast", "sca", "iac"}}, Scope{}, "Secrets（シークレットの検出）は外せません"},
		{"長すぎる", Scope{Include: []string{strings.Repeat("a", MaxPatternBytes+1)}, Tools: all}, Scope{}, "バイトまで"},
		{"多すぎる", Scope{Exclude: many, Tools: all}, Scope{}, "個まで"},
		{"空", Scope{Include: []string{""}, Tools: all}, Scope{}, "空のパターン"},
		{"前後の空白", Scope{Include: []string{" src/"}, Tools: all}, Scope{}, "空白"},
		{"絶対パス", Scope{Include: []string{"/etc/passwd"}, Tools: all}, Scope{}, "/ で始めず"},
		{"親ディレクトリ", Scope{Include: []string{"src/../.."}, Tools: all}, Scope{}, ".."},
		{"カレント", Scope{Include: []string{"./src"}, Tools: all}, Scope{}, ".."},
		{"空の要素", Scope{Include: []string{"a//b"}, Tools: all}, Scope{}, "空の要素"},
		{"否定", Scope{Exclude: []string{"!src/"}, Tools: all}, Scope{}, "使えません"},
		{"文字クラス", Scope{Exclude: []string{"[ab].go"}, Tools: all}, Scope{}, "使えません"},
		{"選択", Scope{Exclude: []string{"*.{go,js}"}, Tools: all}, Scope{}, "使えません"},
		{"バックスラッシュ", Scope{Exclude: []string{`src\a`}, Tools: all}, Scope{}, "使えません"},
		{"制御文字", Scope{Exclude: []string{"a\nb"}, Tools: all}, Scope{}, "制御文字"},
		{"文字の向きを変える文字", Scope{Exclude: []string{"a\u202eb"}, Tools: all}, Scope{}, "文字の向き"},
		{"幅のない空白", Scope{Exclude: []string{"src\u200b/"}, Tools: all}, Scope{}, "見えない文字"},
		{"BOM", Scope{Exclude: []string{"\ufeffsrc/"}, Tools: all}, Scope{}, "見えない文字"},
		{"行の区切り", Scope{Exclude: []string{"a\u2028b"}, Tools: all}, Scope{}, "見えない文字"},
		{"段落の区切り", Scope{Exclude: []string{"a\u2029b"}, Tools: all}, Scope{}, "見えない文字"},
		{"不正な UTF-8", Scope{Exclude: []string{"a\xffb"}, Tools: all}, Scope{}, "文字コード"},
		{"**/** の連続", Scope{Exclude: []string{"a/**/**/b"}, Tools: all}, Scope{}, "**/**"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, msg := Normalize(tt.in)
			if tt.wantErr != "" {
				if !strings.Contains(msg, tt.wantErr) {
					t.Fatalf("msg = %q, want %q", msg, tt.wantErr)
				}
				return
			}
			if msg != "" {
				t.Fatalf("msg = %q", msg)
			}
			if !slices.Equal(got.Include, tt.want.Include) || !slices.Equal(got.Exclude, tt.want.Exclude) || !slices.Equal(got.Tools, tt.want.Tools) {
				t.Fatalf("got = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// 保存の形を往復できること。条件を置いていない状態は空の文字列にする（いままでのプロジェクトとスキャンと同じ扱い）。
func TestEncodeDecode(t *testing.T) {
	if got := Encode(Default()); got != "" {
		t.Fatalf("Encode(Default()) = %q", got)
	}
	d, err := Decode("")
	if err != nil || !d.IsDefault() {
		t.Fatalf("Decode(\"\") = %+v, %v", d, err)
	}
	s, _ := Normalize(Scope{Include: []string{"src/"}, Tools: []string{"sast", "secrets"}})
	raw := Encode(s)
	got, err := Decode(raw)
	if err != nil || !slices.Equal(got.Include, s.Include) || len(got.Exclude) != 0 || !slices.Equal(got.Tools, s.Tools) {
		t.Fatalf("Decode(%s) = %+v, %v", raw, got, err)
	}
	for _, bad := range []string{"{", `{"include":["/abs"],"tools":["sast"]}`, `{"tools":[]}`} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%s) がエラーにならない", bad)
		}
	}
}

// 監査ログの要約にパターンの文字列を入れない。
func TestSummary(t *testing.T) {
	s, _ := Normalize(Scope{Include: []string{"customer-secret-project/"}, Exclude: []string{"a/", "b/"}, Tools: []string{"secrets", "sca", "sast"}})
	got := s.Summary()
	if got != "include=1,exclude=2,tools=sast,sca,secrets" || strings.Contains(got, "customer") {
		t.Fatalf("Summary() = %q", got)
	}
}

// matchCases はパターンの照合の表。
var matchCases = []struct {
	pattern string
	path    string
	want    bool
}{
	{"src/", "src/a.go", true},
	{"src/", "src/x/y/a.go", true},
	{"src/", "src", false},
	{"src/", "srcx/a.go", false},
	{"src/", "lib/src/a.go", false},
	{"src/**", "src/a.go", true},
	{"src/**", "src/x/a.go", true},
	{"**", "a", true},
	{"**", "a/b/c", true},
	{"**/testdata/", "testdata/a", true},
	{"**/testdata/", "x/y/testdata/a/b", true},
	{"**/testdata/", "x/testdatax/a", false},
	{"**/*.go", "a.go", true},
	{"**/*.go", "x/y/a.go", true},
	{"**/*.go", "x/a.gox", false},
	{"*.go", "a.go", true},
	{"*.go", "x/a.go", false},
	{"a/**/b", "a/b", true},
	{"a/**/b", "a/x/y/b", true},
	{"a/**/b", "a/xb", false},
	{"a?c", "abc", true},
	{"a?c", "a/c", false},
	{"a?c", "ac", false},
	{"a.b", "a.b", true},
	{"a.b", "axb", false}, // . は任意の1文字ではない
	{"a+b(c)|d^$", "a+b(c)|d^$", true},
	{"a+b(c)|d^$", "aab(c)|d^$", false},
	{"日本語/*.yaml", "日本語/設定.yaml", true},
	{"Src/", "src/a.go", false}, // 大文字と小文字を区別する
	{"app.py", "app.py", true},
	{"app.py", "x/app.py", false},
	// ファイル名に改行があっても、** と * はまたぐ（PostgreSQL の . と同じ）。[^/] は改行にも当たる。
	{"vendor/", "vendor/x\ny.go", true},
	{"**/*.go", "a\nb/c.go", true},
	{"a*b", "a\nb", true},
}

func TestMatcher(t *testing.T) {
	for _, tt := range matchCases {
		m, err := NewMatcher(Scope{Include: []string{tt.pattern}})
		if err != nil {
			t.Fatalf("%s: %v", tt.pattern, err)
		}
		if got := m.Match(tt.path); got != tt.want {
			inc, _ := Scope{Include: []string{tt.pattern}}.Regexps()
			t.Errorf("Match(%q, %q) = %v, want %v（%s）", tt.pattern, tt.path, got, tt.want, inc)
		}
	}
}

// include が空なら全部、exclude は include より優先する。
func TestMatcherIncludeExclude(t *testing.T) {
	tests := []struct {
		name  string
		scope Scope
		path  string
		want  bool
	}{
		{"条件なし", Scope{}, "any/file", true},
		{"除外だけ", Scope{Exclude: []string{"vendor/"}}, "vendor/a.go", false},
		{"除外だけ（外）", Scope{Exclude: []string{"vendor/"}}, "src/a.go", true},
		{"対象だけ（外）", Scope{Include: []string{"src/", "infra/"}}, "docs/a.md", false},
		{"対象だけ（中）", Scope{Include: []string{"src/", "infra/"}}, "infra/main.tf", true},
		{"除外を優先", Scope{Include: []string{"src/"}, Exclude: []string{"**/testdata/"}}, "src/testdata/key.pem", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := NewMatcher(tt.scope)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Match(tt.path); got != tt.want {
				t.Fatalf("Match(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
