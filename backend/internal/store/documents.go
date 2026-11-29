package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// MaxDocuments は1つのプロジェクトに登録できる文書の数の上限（Issue #60）。
const MaxDocuments = 100

// 文書の登録を断る理由。
var (
	// ErrDocumentExists は、同じ内容の文書がすでに登録されていることを表す。
	ErrDocumentExists = errors.New("同じ内容の文書がすでに登録されています")
	// ErrTooManyDocuments は、文書の数が上限に達していることを表す。
	ErrTooManyDocuments = errors.New("文書の数が上限（100件）に達しています。不要な文書を削除してください")
)

// Document はプロジェクトに登録した文書（仕様書など）。本文はシークレットらしい値を伏せたもの。
type Document struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"projectId"`
	Name      string `json:"name"`
	Format    string `json:"format"`
	// Body は本文。一覧では返さない。
	Body string `json:"body,omitempty"`
	// Masked は、シークレットらしい値を伏せた箇所があれば true。
	Masked bool `json:"masked"`
	// UseForAI は、AI 解析に使う文書なら true（Issue #63）。既定は false。
	UseForAI  bool      `json:"useForAI"`
	SizeBytes int64     `json:"sizeBytes"`
	SHA256    string    `json:"sha256"`
	CreatedAt time.Time `json:"createdAt"`
}

// CreateDocument は文書を保存する。SizeBytes と SHA256 は呼び出し側が Body から計算して渡す。
// 同じ内容の文書があれば ErrDocumentExists、数が上限なら ErrTooManyDocuments を返す。返す値に本文は含めない。
func (s *Store) CreateDocument(ctx context.Context, d Document) (Document, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Document{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var total, same int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN sha256 = ? THEN 1 ELSE 0 END), 0) FROM documents WHERE project_id = ?`, d.SHA256, d.ProjectID).Scan(&total, &same); err != nil {
		return Document{}, err
	}
	if same > 0 {
		return Document{}, ErrDocumentExists
	}
	if total >= MaxDocuments {
		return Document{}, ErrTooManyDocuments
	}
	now := s.ts()
	masked := 0
	if d.Masked {
		masked = 1
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO documents (project_id, name, format, body, masked, size_bytes, sha256, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id`, d.ProjectID, d.Name, d.Format, d.Body, masked, d.SizeBytes, d.SHA256, now, now).Scan(&d.ID); err != nil {
		return Document{}, err
	}
	if err := tx.Commit(); err != nil {
		return Document{}, err
	}
	d.Body = ""
	d.CreatedAt = mustTime(now)
	return d, nil
}

// ListDocuments はプロジェクトの文書を新しい順に返す。本文は含めない。
func (s *Store) ListDocuments(ctx context.Context, projectID int64, offset, limit int) ([]Document, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM documents WHERE project_id = ?`, projectID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, project_id, name, format, masked, use_for_ai, size_bytes, sha256, created_at
		FROM documents WHERE project_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, projectID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Document{}
	for rows.Next() {
		var d Document
		var masked, useForAI int
		var created string
		if err := rows.Scan(&d.ID, &d.ProjectID, &d.Name, &d.Format, &masked, &useForAI, &d.SizeBytes, &d.SHA256, &created); err != nil {
			return nil, 0, err
		}
		d.Masked, d.UseForAI, d.CreatedAt = masked != 0, useForAI != 0, mustTime(created)
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// GetDocument はプロジェクトの文書を本文つきで返す。無ければ ErrNotFound。
func (s *Store) GetDocument(ctx context.Context, projectID, documentID int64) (Document, error) {
	var d Document
	var masked, useForAI int
	var created string
	err := s.db.QueryRowContext(ctx, `SELECT id, project_id, name, format, body, masked, use_for_ai, size_bytes, sha256, created_at
		FROM documents WHERE project_id = ? AND id = ?`, projectID, documentID).
		Scan(&d.ID, &d.ProjectID, &d.Name, &d.Format, &d.Body, &masked, &useForAI, &d.SizeBytes, &d.SHA256, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Document{}, ErrNotFound
	}
	if err != nil {
		return Document{}, err
	}
	d.Masked, d.UseForAI, d.CreatedAt = masked != 0, useForAI != 0, mustTime(created)
	return d, nil
}

// SetDocumentUseForAI は、文書を AI 解析に使うかを切り替える（Issue #63）。無ければ ErrNotFound。
func (s *Store) SetDocumentUseForAI(ctx context.Context, projectID, documentID int64, use bool) error {
	v := 0
	if use {
		v = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE documents SET use_for_ai = ?, updated_at = ? WHERE project_id = ? AND id = ?`, v, s.ts(), projectID, documentID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DocumentsForAI は、プロジェクトの文書のうち AI 解析に使うものを、本文つきで古い順に返す（Issue #63）。
func (s *Store) DocumentsForAI(ctx context.Context, projectID int64) ([]Document, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, project_id, name, format, body, masked, size_bytes, sha256, created_at
		FROM documents WHERE project_id = ? AND use_for_ai = 1 ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Document{}
	for rows.Next() {
		var d Document
		var masked int
		var created string
		if err := rows.Scan(&d.ID, &d.ProjectID, &d.Name, &d.Format, &d.Body, &masked, &d.SizeBytes, &d.SHA256, &created); err != nil {
			return nil, err
		}
		d.Masked, d.UseForAI, d.CreatedAt = masked != 0, true, mustTime(created)
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteDocument はプロジェクトの文書を1件削除する。無ければ ErrNotFound。
func (s *Store) DeleteDocument(ctx context.Context, projectID, documentID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM documents WHERE project_id = ? AND id = ?`, projectID, documentID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
