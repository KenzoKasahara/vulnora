package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// 暗号化した秘密情報（Issue #88）。値の暗号化と復号は呼び出し側（credential、auth）が行い、store は暗号文だけを扱う。

// GetCredential は ref の暗号化した値を返す。無ければ ErrNotFound。
func (s *Store) GetCredential(ctx context.Context, ref string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT sealed FROM credentials WHERE ref = ?`, ref).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// PutCredential は ref に暗号化した値を置く。既にあれば置き換える。
func (s *Store) PutCredential(ctx context.Context, ref, sealed string) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `INSERT INTO credentials (ref, sealed, created_at, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (ref) DO UPDATE SET sealed = excluded.sealed, updated_at = excluded.updated_at`, ref, sealed, now, now)
	return err
}

// DeleteLegacyGitCredentials は、前の版の Git のトークン（参照キーが git-token: で始まるもの）を消し、消した数を返す（Issue #194）。
// Git の URL からの取り込みは削除したので、この行を使う処理は無い。接頭辞は固定で、呼び出し側からは変えられない
// （ほかの秘密情報を消さないため）。
func (s *Store) DeleteLegacyGitCredentials(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE ref LIKE 'git-token:%'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteCredential は ref の値を消す。無ければ ErrNotFound。
func (s *Store) DeleteCredential(ctx context.Context, ref string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE ref = ?`, ref)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// 暗号化した値の種類。
const (
	SealedCredential = "credential" // credentials.sealed（Ref に参照キー）
	SealedTOTP       = "totp"       // users.totp_secret（UserID に利用者の番号）
)

// SealedValue は、DB にある暗号化した値の1つ。
type SealedValue struct {
	Kind   string
	Ref    string
	UserID int64
	Sealed string
}

// SealedValues は、DB にある暗号化した値をすべて返す。鍵が合っているかを起動時に確かめるために使う。
func (s *Store) SealedValues(ctx context.Context) ([]SealedValue, error) {
	return sealedValues(ctx, s.db)
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func sealedValues(ctx context.Context, q queryer) ([]SealedValue, error) {
	creds, err := scanSealed(ctx, q, SealedCredential, `SELECT ref, sealed FROM credentials ORDER BY ref`)
	if err != nil {
		return nil, err
	}
	totp, err := scanSealed(ctx, q, SealedTOTP, `SELECT id, totp_secret FROM users WHERE totp_secret <> '' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return append(creds, totp...), nil
}

// scanSealed は、1列目に参照キーか利用者の番号、2列目に暗号化した値を返す query を読む。
func scanSealed(ctx context.Context, q queryer, kind, query string) ([]SealedValue, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedValue
	for rows.Next() {
		v := SealedValue{Kind: kind}
		var err error
		if kind == SealedTOTP {
			err = rows.Scan(&v.UserID, &v.Sealed)
		} else {
			err = rows.Scan(&v.Ref, &v.Sealed)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// RewrapSecrets は、暗号化した値をすべて rewrap で暗号化し直す（鍵の入れ替え。Issue #88）。
// 1つのトランザクションで行い、1つでも失敗したら何も変えない。暗号化し直した数を返す。
func (s *Store) RewrapSecrets(ctx context.Context, rewrap func(SealedValue) (string, error)) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	vals, err := sealedValues(ctx, tx)
	if err != nil {
		return 0, err
	}
	now := s.ts()
	for _, v := range vals {
		sealed, err := rewrap(v)
		if err != nil {
			return 0, err
		}
		switch v.Kind {
		case SealedCredential:
			_, err = tx.ExecContext(ctx, `UPDATE credentials SET sealed = ?, updated_at = ? WHERE ref = ?`, sealed, now, v.Ref)
		case SealedTOTP:
			_, err = tx.ExecContext(ctx, `UPDATE users SET totp_secret = ?, updated_at = ? WHERE id = ?`, sealed, now, v.UserID)
		default:
			err = fmt.Errorf("unknown kind %q", v.Kind)
		}
		if err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(vals), nil
}

// Ping は DB に届くかを確かめる（ヘルスチェック。Issue #88）。
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}
