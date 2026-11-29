package store

import (
	"context"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store/pgtest"
)

// openFor は、テスト用に store を開く。VULNORA_TEST_POSTGRES_URL の PostgreSQL に、テストごとの schema を作る。
// 接続先が無ければ、テストを飛ばす。
func openFor(t testing.TB, ctx context.Context) (*Store, error) {
	t.Helper()
	return Open(ctx, pgtest.SchemaDSN(t))
}
