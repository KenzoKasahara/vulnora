package diagram

import (
	"strings"
	"testing"
)

// fakeGHToken は形式だけを合わせた無効な値。
const fakeGHToken = "ghp_" + "000000000000000000000000000000000000"

// 切り詰めの境目に値があっても、値の一部を残さない（Issue #165）。
// 先に切り詰めると、値の途中で切れて形式に一致しなくなり、伏せられずに残る。
func TestCleanMasksBeforeTruncate(t *testing.T) {
	tests := []struct {
		name string
		in   string
		gone string // 結果に残ってはいけない、値の一部
	}{
		{"決まった形式", "svc-" + strings.Repeat("a", maxLabelRune-20) + "-" + fakeGHToken, "ghp_"},
		// 伏せたあとの [MASKED] は、記号が空白になり、境目で切れてもよい。値の先頭（n）が残らないことを確かめる。
		{"代入", strings.Repeat("a", maxLabelRune-12) + " password=not-a-real-password-1234", "password=n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clean(tt.in, maxLabelRune); strings.Contains(got, tt.gone) {
				t.Fatalf("値の一部が残っている: %q", got)
			}
		})
	}
}

// 図を作るとき、IaC から拾った値を伏せてから切り詰める。
func TestGenerateMasksLabels(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/compose.yaml": "services:\n  web:\n    image: registry.example.com/" + strings.Repeat("a", 20) + "/" + fakeGHToken + "\n",
	})
	got, err := Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Mermaid, "ghp_") {
		t.Fatalf("値の一部が残っている\n%s", got.Mermaid)
	}
}

// アップロードした図の部品の呼び名も、伏せてから切り詰める。
func TestComponentsMasksBeforeTruncate(t *testing.T) {
	label := strings.Repeat("a", maxComponentRunes-10) + " " + fakeGHToken
	got := Components("flowchart LR\n  a[\"" + label + "\"] --> b[\"api\"]")
	if len(got) != 2 {
		t.Fatalf("got = %q", got)
	}
	if strings.Contains(got[0], "ghp_") || !strings.Contains(got[0], "[MASKED]") {
		t.Fatalf("got[0] = %q", got[0])
	}
}
