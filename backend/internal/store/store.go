// Package store は DB への保存を扱う。SQL は必ずプレースホルダで組み立て、文字列連結しない。
//
// DB は PostgreSQL（Issue #142 で SQLite をやめた）。SQL のプレースホルダは ? で書き、ドライバの層（db.go）が $n に書き換える。
// 追加した行の番号は RETURNING id で受け取る。マイグレーションは migrations に番号順に置く。
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotFound は対象のレコードが無いことを表す。
var ErrNotFound = errors.New("not found")

// ErrProjectMismatch は、渡されたプロジェクトの番号が、親の行（スキャン、検出結果）のプロジェクトと違うことを表す（Issue #321）。
// 呼び出し側の不具合で、ほかのプロジェクトの行とつながらないように、何も保存せずに返す。
var ErrProjectMismatch = errors.New("project mismatch")

// Store は DB へのアクセスをまとめる。
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// Open は PostgreSQL の DB を開き、未適用のマイグレーションを適用する（Issue #89、#142）。
// dsn は接続先（パスワードを含みうる）。エラーやログに dsn を含めない。
//
// 接続は1本にする（2026-11-13 に利用者と合意）。書き込みを一列にし、確認と更新を別の SQL で
// 行っている箇所（最後の管理者の確認など）で、同時に書き込んだときの不整合を起こさないため。
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := PostgresDB(dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	pingCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("PostgreSQL に接続できません: %w", err)
	}
	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close は DB を閉じる。
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	const dir = "migrations/"
	names, err := fs.Glob(migrationFS, dir+"*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(strings.TrimPrefix(name, dir), ".sql")
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		body, err := migrationFS.ReadFile(name)
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, s.ts()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ts は保存用の時刻文字列（UTC、ISO 8601）を返す。
func (s *Store) ts() string { return s.now().Format(time.RFC3339Nano) }

func parseTime(v sql.NullString) *time.Time {
	if !v.Valid || v.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, v.String)
	if err != nil {
		return nil
	}
	return &t
}

func mustTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t
}
