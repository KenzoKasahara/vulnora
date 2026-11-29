package scanscope

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
)

// Issue #248: 差分の SQL は同じ正規表現を PostgreSQL の ~ で使う。照合の表が Go と同じ結果になることを確かめる。
func TestMatchCasesOnPostgres(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	db := storetest.RawDB(t, st)
	for _, tt := range matchCases {
		inc, _ := Scope{Include: []string{tt.pattern}}.Regexps()
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT $1::text ~ $2::text`, tt.path, inc).Scan(&got); err != nil {
			t.Fatalf("%q: %v", tt.pattern, err)
		}
		if got != tt.want {
			t.Errorf("PostgreSQL: %q ~ %q（%s）= %v, want %v", tt.path, tt.pattern, inc, got, tt.want)
		}
	}
}

// 上限いっぱいの条件（50 個 × 200 バイト、* と ** の多いパターン）でも、PostgreSQL で正規表現を作れて、照合が重くならない。
// メンバーなら誰でも条件を保存できるので、差分の SQL を重くする条件を置けないことを確かめる（要件 17.5）。
func TestWorstCasePatternsOnPostgres(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	db := storetest.RawDB(t, st)

	shapes := []string{"*a", "**/a*", "a?*"}
	for _, shape := range shapes {
		t.Run(shape, func(t *testing.T) {
			ps := make([]string, MaxPatterns)
			for i := range ps {
				p := strings.Repeat(shape+"/", MaxPatternBytes/(len(shape)+1))
				// 末尾だけ変えて、パターンを互いに違うものにする（重複はまとめられるため）。
				p = p[:len(p)-1-len(strconv.Itoa(i))] + strconv.Itoa(i)
				ps[i] = p
			}
			sc, msg := Normalize(Scope{Include: ps, Exclude: ps, Tools: AllTools})
			if msg != "" {
				t.Fatalf("検証で拒否された: %s", msg)
			}
			inc, exc := sc.Regexps()
			// 当たらない長いパスを、多めに照合する（後戻りが起きやすい形）。
			path := strings.Repeat("a/", 1000) + "b"
			start := time.Now()
			var n int
			err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM generate_series(1, 200) g
				WHERE ($1::text || g::text) ~ $2::text AND ($1::text || g::text) !~ $3::text`, path, inc, exc).Scan(&n)
			if err != nil {
				t.Fatalf("PostgreSQL で照合できない: %v", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("照合が重い: %v", d)
			}
		})
	}
}
