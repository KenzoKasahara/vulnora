package secretmask

import (
	"strings"
	"testing"
)

// Issue #355: 認識した代入の値を、途中で切らずに伏せる。値は形式だけを合わせた無効なもの。
func TestTextFullValue(t *testing.T) {
	hex32 := strings.Repeat("0a", 16)
	tests := []struct {
		name string
		in   string
		gone []string // 結果に残ってはいけない文字列
		want string   // 結果と一致すべき文字列
	}{
		// Issue の表の7行。
		{"空白を含む引用符の値", `password = "correct horse battery staple"`, []string{"horse", "staple"}, `password = "[MASKED]"`},
		{"; を含む引用符の値", `password = "p@ss;word12345"`, []string{"word12345"}, `password = "[MASKED]"`},
		{"最初の語が短い引用符の値", `password: "ab cdefgh ijkl"`, []string{"cdefgh", "ijkl"}, `password: "[MASKED]"`},
		{"=> の値", `'password' => 'hunter2222'`, []string{"hunter2222"}, `'password' => '[MASKED]'`},
		{"XML の要素", `<password>hunter2222</password>`, []string{"hunter2222"}, `<password>[MASKED]</password>`},
		{"DB_PASS", `DB_PASS=hunter2222`, []string{"hunter2222"}, `DB_PASS=[MASKED]`},
		{"passphrase", `passphrase = "not a real phrase"`, []string{"real phrase"}, `passphrase = "[MASKED]"`},
		{"Token のスキーム", "Authorization: Token " + hex32, []string{hex32}, "Authorization: [MASKED]"},
		// そのほかの形。
		{"エスケープした引用符を含む値", `token = "ab\"cd efgh"`, []string{"efgh"}, `token = "[MASKED]"`},
		{"JSON のキー", `{"api_key": "abcd efgh, ijkl"}`, []string{"efgh", "ijkl"}, `{"api_key": "[MASKED]"}`},
		{"コマンドの --pass", `mysql --pass=hunter2222 db`, []string{"hunter2222"}, `mysql --pass=[MASKED] db`},
		{"属性のある要素", `<db:password type="x">hunter 2222</db:password>`, []string{"hunter"}, `<db:password type="x">[MASKED]</db:password>`},
		// 後ろに長い語が続いても、伏せ直すたびに語を消さない（構成図の伏せ方で、MASKED をスキームの語と見ない）。
		{"Token の後ろに続く語", "Authorization: Token " + hex32 + " somethinglong anotherlongword", []string{hex32}, "Authorization: [MASKED] somethinglong anotherlongword"},
		{"Bearer の後ろに続く語", "Authorization: Bearer " + hex32 + " somethinglong anotherlongword", []string{hex32}, "Authorization: [MASKED] somethinglong anotherlongword"},
		// 要素の中身は1行に限る。閉じていない <token> から先の行をまとめて伏せない。
		{"整形した XML の要素", "<password>\n    hunter2222\n</password>", []string{"hunter2222"}, "<password>\n    [MASKED]\n</password>"},
		// AI への入力では、MASKED という語をスキームにしても、後ろの値を伏せる（構成図の伏せ方のための除外は効かない）。
		{"MASKED というスキーム", "Authorization: MASKED s3cr3tvalue1234", []string{"s3cr3tvalue1234"}, "Authorization: [MASKED]"},
		{"行をまたぐ要素は伏せない", "A[\"<token>\"] --> B[db]\nB --> C[api]\nC --> D[\"x</y>\"]", nil, "A[\"<token>\"] --> B[db]\nB --> C[api]\nC --> D[\"x</y>\"]"},
		{"閉じていない引用符はいままでどおり", `password = "abcd efgh`, []string{"abcd"}, `password = "[MASKED] efgh`},
		// 伏せないもの。
		{"語の途中の pass", `bypass = enabled_value; compass: northwest`, nil, `bypass = enabled_value; compass: northwest`},
		{"pass で始まる別の語", `passenger_count = 12345`, nil, `passenger_count = 12345`},
		{"アロー関数", `tokens.map(token => token.trim())`, nil, `tokens.map(token => token.trim())`},
		{"短い引用符の値", `password = "abc"`, nil, `password = "abc"`},
		{"空の値", `password = ""`, nil, `password = ""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Text(tt.in)
			for _, bad := range tt.gone {
				if strings.Contains(got, bad) {
					t.Fatalf("%q が残っている: %q", bad, got)
				}
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
			// 伏せた結果にもう一度かけても変わらない（構成図の候補はこれに頼っている。#412）。
			if again := Text(got); again != got {
				t.Fatalf("2回目で変わった: %q → %q", got, again)
			}
			once := Replace(tt.in, keepSyntax)
			if twice := Replace(once, keepSyntax); twice != once {
				t.Fatalf("構成図の伏せ方で2回目に変わった: %q → %q", once, twice)
			}
		})
	}
}

// keepSyntax は、構成図の伏せ方（diagram.Mask の hide）と同じく、MASKED と囲みの文字と改行だけを残す。
func keepSyntax(v string) string {
	return "MASKED" + strings.Map(func(r rune) rune {
		if strings.ContainsRune("[]{}()|\n", r) {
			return r
		}
		return -1
	}, v)
}
