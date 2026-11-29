// Package storetest は、ほかのパッケージのテストで store を開くための補助（Issue #89、#142）。
//
// 環境変数 VULNORA_TEST_POSTGRES_URL の PostgreSQL に、テストごとの schema を作って開く。無ければテストを飛ばす。
package storetest

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/pgtest"
)

// dsns は、開いた Store ごとの接続先（テストの schema を含む）。RawDB で同じ DB を開くために覚えておく。
var dsns sync.Map

// Open は store を開く。
func Open(t testing.TB, ctx context.Context) (*store.Store, error) { //nolint:revive // testing.TB を先頭に置く
	t.Helper()
	dsn := pgtest.SchemaDSN(t)
	st, err := store.Open(ctx, dsn)
	if err == nil {
		dsns.Store(st, dsn)
		t.Cleanup(func() { dsns.Delete(st) })
	}
	return st, err
}

// RawDB は、st と同じ DB を直接開く（監査ログやシークレットが DB に残っていないかを確かめるため）。
// SQL は store と同じく ? で書ける。テストの終わりに閉じる。st は Open で開いたもの。
func RawDB(t testing.TB, st *store.Store) *sql.DB {
	t.Helper()
	v, ok := dsns.Load(st)
	if !ok {
		t.Fatal("storetest.Open で開いた store ではありません")
	}
	db, err := store.PostgresDB(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
