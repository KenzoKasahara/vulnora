package diagram

import (
	"strings"
	"testing"
)

// 保存する図の伏せ方（Issue #179）。値の中の囲みの文字と改行は残し、角かっこを足さず、何度かけても変わらない。
// 値は形式だけを合わせた無効なもの。
func TestMask(t *testing.T) {
	keyBody := strings.Repeat("A", 40)
	tests := []struct {
		name string
		in   string
		gone []string // 結果に残ってはいけない文字列
		want string   // 結果に含まれるべき文字列
	}{
		{"引用符の中のトークン", `a["api ` + fakeGHToken + `"]`, []string{fakeGHToken}, `a["api MASKED"]`},
		{"代入。閉じかっこを消さない", "b[db password=not-a-real-password-1234]", []string{"not-a-real"}, "b[db password=MASKED]"},
		{"| を含む値", "b[db password=ab|cdefgh]", []string{"cdefgh", "ab|"}, "b[db password=MASKED|]"},
		{"( を含む値", "b[db password=Xy(9secretvalue)]", []string{"9secret", "Xy"}, "b[db password=MASKED()]"},
		{"URL の認証情報", "c[https://bob:not-a-real-password-1234@example.com]", []string{"bob", "not-a-real"}, "c[https://MASKED@example.com]"},
		{"( を含む URL の認証情報", "c[https://bob:pa(ss1234@example.com]", []string{"bob", "ss1234"}, "c[https://MASKED(@example.com]"},
		{"かっこのあるヘッダーの PGP の秘密鍵", "%% -----BEGIN PGP PRIVATE KEY BLOCK-----\n%% Version: GnuPG v1 (GNU/Linux)\n%% " + keyBody + "\n%% -----END PGP PRIVATE KEY BLOCK-----\na[x]",
			[]string{keyBody, "GnuPG"}, "MASKED\nMASKED()\nMASKED\nMASKED\na[x]"},
		{"END の無い秘密鍵", "flowchart LR\n  a[x]\n%% -----BEGIN RSA PRIVATE KEY-----\n%% " + keyBody, []string{keyBody}, "flowchart LR\n  a[x]\nMASKED\nMASKED"},
		{"伏せるものが無い", "flowchart LR\n  a[\"api\"] --> b[(db)]", nil, "flowchart LR\n  a[\"api\"] --> b[(db)]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Mask(tt.in)
			for _, bad := range append(tt.gone, "[MASKED]") {
				if strings.Contains(got, bad) {
					t.Fatalf("%q が残っている:\n%s", bad, got)
				}
			}
			if !strings.Contains(got, tt.want) {
				t.Fatalf("want %q\ngot:\n%s", tt.want, got)
			}
			if again := Mask(got); again != got {
				t.Fatalf("2回目で変わった:\n%s\n%s", got, again)
			}
		})
	}
}

// 囲みの文字を消さないので、伏せたあとも部品の呼び名を読める（Components はもう一度伏せ、[MASKED] にする）。
func TestMaskKeepsComponents(t *testing.T) {
	got := Mask("flowchart LR\n  a[\"api " + fakeGHToken + "\"] --> b[db password=not-a-real-password-1234]\n  c[https://bob:not-a-real-password-1234@example.com]")
	if c := strings.Join(Components(got), "|"); c != "api MASKED|db password=[MASKED]|https://MASKED@example.com" {
		t.Fatalf("components = %q", c)
	}
}

// 候補の key は、伏せた値によらない（Issue #183）。伏せた図と一緒に返すので、値を当てる手がかりにさせない。
func TestCandidateKeyIgnoresSecret(t *testing.T) {
	keyOf := func(password string) string {
		t.Helper()
		root := writeTree(t, map[string]string{"u1/arch.mmd": "flowchart LR\n  b[db password=" + password + "]"})
		items, err := FindCandidates(t.Context(), root)
		if err != nil || len(items) != 1 {
			t.Fatalf("items = %v, err = %v", items, err)
		}
		return items[0].Key
	}
	if a, b := keyOf("not-a-real-password-1234"), keyOf("another-fake-value-5678"); a != b {
		t.Fatalf("値で key が変わった: %s %s", a, b)
	}
}

// 候補は伏せたあとの図を返す（Issue #412）。呼び出し側（サーバーのキャッシュ）が生値を持たないように。
// 保存のときにもう一度 Mask と Normalize をかけても、同じ図になる（保存される図は、この変更の前と変わらない）。
func TestFindCandidatesReturnsMasked(t *testing.T) {
	const raw = "flowchart LR\n  a[\"api " + fakeGHToken + "\"] --> b[db password=not-a-real-password-1234]\n  c[https://bob:pa(ss1234@example.com]"
	root := writeTree(t, map[string]string{
		"u1/arch.mmd":  raw,
		"u1/README.md": "# 構成\n\n```mermaid\n" + raw + "\n```\n",
	})
	items, err := FindCandidates(t.Context(), root)
	if err != nil || len(items) != 2 {
		t.Fatalf("items = %v, err = %v", items, err)
	}
	for _, c := range items {
		for _, bad := range []string{fakeGHToken, "not-a-real", "bob", "ss1234"} {
			if strings.Contains(c.Mermaid, bad) {
				t.Fatalf("%s: %q が残っている:\n%s", c.Path, bad, c.Mermaid)
			}
		}
		normalized, err := Normalize(raw)
		if err != nil {
			t.Fatal(err)
		}
		if want := Mask(normalized); c.Mermaid != want {
			t.Fatalf("%s: 一覧に出していた図と違う:\n%s\n%s", c.Path, c.Mermaid, want)
		}
		// saveDiagram と同じ処理をもう一度かけても変わらない。
		saved, err := Normalize(Mask(c.Mermaid))
		if err != nil || saved != c.Mermaid {
			t.Fatalf("%s: 保存で変わった: %v\n%s\n%s", c.Path, err, c.Mermaid, saved)
		}
	}
}
