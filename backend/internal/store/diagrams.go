package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// 構成図の入手元（Issue #37）。
const (
	DiagramOriginRepo   = "repo"   // リポジトリにあった図
	DiagramOriginUpload = "upload" // 利用者が別途アップロードした図
	DiagramOriginIaC    = "iac"    // IaC から作成した図
	DiagramOriginSource = "source" // ソースから推定して作成した図
	DiagramOriginImage  = "image"  // 画像の構成図から AI で読み取った図（Issue #70）
)

// Diagram はプロジェクトのシステム構成図。プロジェクトごとに1つだけ持つ。
type Diagram struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"projectId"`
	Origin    string `json:"origin"`
	Mermaid   string `json:"mermaid"`
	// Inferred はソースからの推定で作った図なら true。不完全な可能性がある。
	Inferred bool `json:"inferred"`
	// SourcePath は Origin が repo のとき、図があったファイルのパス。それ以外は空。
	SourcePath string `json:"sourcePath"`
	// HasImage は、元の画像（Origin が image のとき）をワークスペースに持っていれば true。
	HasImage bool `json:"hasImage"`
	// Model は、画像から読み取ったときに使ったモデル。それ以外は空。
	Model     string    `json:"model"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

const diagramColumns = `id, project_id, origin, mermaid, inferred, source_path, has_image, model, created_at, updated_at`

func scanDiagram(row interface{ Scan(...any) error }) (Diagram, error) {
	var d Diagram
	var inferred, hasImage int
	var created, updated string
	if err := row.Scan(&d.ID, &d.ProjectID, &d.Origin, &d.Mermaid, &inferred, &d.SourcePath, &hasImage, &d.Model, &created, &updated); err != nil {
		return Diagram{}, err
	}
	d.Inferred, d.HasImage = inferred != 0, hasImage != 0
	d.CreatedAt, d.UpdatedAt = mustTime(created), mustTime(updated)
	return d, nil
}

// SaveDiagram はプロジェクトの構成図を保存する。すでにあれば置き換える。
func (s *Store) SaveDiagram(ctx context.Context, d Diagram) (Diagram, error) {
	now := s.ts()
	inferred, hasImage := 0, 0
	if d.Inferred {
		inferred = 1
	}
	if d.HasImage {
		hasImage = 1
	}
	row := s.db.QueryRowContext(ctx, `INSERT INTO diagrams (project_id, origin, mermaid, inferred, source_path, has_image, model, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(project_id) DO UPDATE SET
			origin = excluded.origin, mermaid = excluded.mermaid, inferred = excluded.inferred,
			source_path = excluded.source_path, has_image = excluded.has_image, model = excluded.model, updated_at = excluded.updated_at
		RETURNING `+diagramColumns, d.ProjectID, d.Origin, d.Mermaid, inferred, d.SourcePath, hasImage, d.Model, now, now)
	return scanDiagram(row)
}

// GetDiagram はプロジェクトの構成図を返す。無ければ ErrNotFound。
func (s *Store) GetDiagram(ctx context.Context, projectID int64) (Diagram, error) {
	d, err := scanDiagram(s.db.QueryRowContext(ctx, `SELECT `+diagramColumns+` FROM diagrams WHERE project_id = ?`, projectID))
	if errors.Is(err, sql.ErrNoRows) {
		return Diagram{}, ErrNotFound
	}
	return d, err
}

// DeleteDiagram はプロジェクトの構成図を削除する。無ければ ErrNotFound。
func (s *Store) DeleteDiagram(ctx context.Context, projectID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM diagrams WHERE project_id = ?`, projectID)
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
