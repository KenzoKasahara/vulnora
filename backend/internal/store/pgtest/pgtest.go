// Package pgtest は、DB を使うテストを PostgreSQL で流すための補助（Issue #89、#142）。
//
// 接続先は環境変数 VULNORA_TEST_POSTGRES_URL で渡す（infra/compose.test.yaml）。無ければ、DB を使うテストは飛ばす
// （DB を使わないテストは、コンテナでのチェック（docker build --target check）で流す）。
// テストごとに新しい schema を作り、それを search_path にした接続先を渡すので、テストどうしのデータは混ざらない。
// store に依存しない（store の中のテストからも使うため）。
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL のドライバ
)

// Env は、テストで使う PostgreSQL の接続先を渡す環境変数。
const Env = "VULNORA_TEST_POSTGRES_URL"

// URL は、テストで使う PostgreSQL の接続先を返す。空なら DB を使うテストは飛ばす。
func URL() string { return os.Getenv(Env) }

// SchemaDSN は、テスト用に新しい schema を作り、それを search_path にした接続先を返す。テストの終わりに schema を消す。
// 接続先が無ければ、テストを飛ばす。
func SchemaDSN(t testing.TB) string {
	t.Helper()
	base := URL()
	if base == "" {
		t.Skip(Env + " が無いので、DB を使うテストを飛ばす（infra/compose.test.yaml で流す）")
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := "t_" + hex.EncodeToString(b)
	db, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// schema の名前は上で作った英数字だけなので、識別子として埋め込んでよい。
	if _, err := db.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil {
		db.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		defer db.Close()
		if _, err := db.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
