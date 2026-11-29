package diagram

import (
	"strconv"
	"strings"
	"testing"
)

func TestComponents(t *testing.T) {
	var many strings.Builder
	many.WriteString("flowchart LR\n")
	for i := range maxComponents + 5 {
		many.WriteString("  n" + strconv.Itoa(i) + "[\"part " + strconv.Itoa(i) + "\"]\n")
	}
	tests := []struct {
		name string
		in   string
		want string // 部品を | でつないだもの
	}{
		{"アプリが作った図", "%% 注意\nflowchart LR\n    n0{{\"web<br/>nginx:1.27\"}}\n    n1[\"api\"]\n    n2[(\"db<br/>postgres:16\")]\n    n3([\"利用者・外部\"])\n    n4[[\"jobs\"]]\n    n5(\"Stripe\")\n    n3 -->|\"8080\"| n0\n    n0 --> n1",
			"web nginx:1.27|api|db postgres:16|利用者・外部|jobs|Stripe"},
		{"つながりの中で定義した部品", "graph TD\n  U[利用者] --> LB[ロードバランサー]\n  LB --> APP[アプリ]\n  APP -->|SQL| DB[(データベース)]",
			"利用者|ロードバランサー|アプリ|データベース"},
		{"引用符の中のかっこ", "flowchart LR\n  a[\"Go (単一バイナリ)\"] --> b((外部))", "Go (単一バイナリ)|外部"},
		{"まとまりの名前と見た目の指定は部品にしない", "flowchart LR\n  subgraph PC[\"利用者の PC\"]\n    a[アプリ]\n  end\n  classDef x fill:#fff\n  style a fill:#f9f\n  click a call f(1)",
			"アプリ"},
		{"同じ部品は1回だけ", "flowchart LR\n  a[アプリ] --> b[DB]\n  a[アプリ] --> c[DB]", "アプリ|DB"},
		{"部品の定義が無い", "flowchart LR\n  a --> b", ""},
		{"flowchart 以外は読まない", "C4Context\n  Person(user, \"User\")\n  System(app, \"App\")", ""},
		{"sequenceDiagram は読まない", "sequenceDiagram\n  A->>B: hi", ""},
		{"上限まで", many.String(), "part 0|part 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Components(tt.in)
			if tt.name == "上限まで" {
				if len(got) != maxComponents || !strings.HasPrefix(strings.Join(got, "|"), tt.want) {
					t.Fatalf("len = %d, got %v", len(got), got)
				}
				return
			}
			if s := strings.Join(got, "|"); s != tt.want {
				t.Fatalf("got %q, want %q", s, tt.want)
			}
		})
	}
}
