package store

import "testing"

func TestRebind(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"順に番号を振る", `SELECT * FROM t WHERE a = ? AND b = ?`, `SELECT * FROM t WHERE a = $1 AND b = $2`},
		{"文字列の中は書き換えない", `SELECT '?', a FROM t WHERE b = ? AND c = 'x?y'`, `SELECT '?', a FROM t WHERE b = $1 AND c = 'x?y'`},
		{"重ねた引用符", `SELECT 'it''s ?' WHERE a = ?`, `SELECT 'it''s ?' WHERE a = $1`},
		{"引用した名前", `SELECT "a?" FROM t WHERE b = ?`, `SELECT "a?" FROM t WHERE b = $1`},
		{"行コメント", "SELECT a -- b = ?\nFROM t WHERE c = ?", "SELECT a -- b = ?\nFROM t WHERE c = $1"},
		{"ブロックコメント", `SELECT /* ? */ a FROM t WHERE c = ?`, `SELECT /* ? */ a FROM t WHERE c = $1`},
		{"閉じていない文字列", `SELECT ? , 'abc`, `SELECT $1 , 'abc`},
		{"10個以上", `VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, `VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`},
		{"? が無い", `SELECT 1`, `SELECT 1`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rebind(tt.in); got != tt.want {
				t.Fatalf("rebind() = %q, want %q", got, tt.want)
			}
		})
	}
}
