package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Project はスキャン対象をまとめる単位。
type Project struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// TargetDate は目標日（YYYY-MM-DD）。修正を終えたい日（リリース前の締め切りなど。Issue #109）。未設定なら空。
	TargetDate string `json:"targetDate"`
	// TargetOverdue は目標日が今日（利用者の PC のタイムゾーン）より前なら true。当日は false。
	TargetOverdue bool `json:"targetOverdue"`
	// Classification は機密区分（C0〜C3）。SendLevel は外部 AI への送信レベル（none、metadata、snippet、full）。
	// 既定は C3 と none（送信しない）。変えられるのは管理者だけ（Issue #6）。
	Classification string    `json:"classification"`
	SendLevel      string    `json:"sendLevel"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// Upload はアップロードされたファイル1件。
type Upload struct {
	ID           int64     `json:"id"`
	ProjectID    int64     `json:"projectId"`
	OriginalName string    `json:"originalName"`
	StoredName   string    `json:"-"`
	Kind         string    `json:"kind"`
	SizeBytes    int64     `json:"sizeBytes"`
	SHA256       string    `json:"sha256"`
	FileCount    int       `json:"fileCount"`
	SkippedCount int       `json:"skippedCount"`
	CreatedAt    time.Time `json:"createdAt"`
}

// ProjectInput はプロジェクトの作成と変更で受け取る項目。
type ProjectInput struct {
	Name       string
	TargetDate string // YYYY-MM-DD。空なら未設定
}

// ValidDate は s が実在する日付（YYYY-MM-DD）なら true を返す。
func ValidDate(s string) bool { return validDate(s) }

const projectColumns = `id, name, target_date, classification, send_level, created_at, updated_at`

// scanProject は projectColumns の順で読んだ1行を Project にする。
func (s *Store) scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var p Project
	var target sql.NullString
	var created, updated string
	if err := row.Scan(&p.ID, &p.Name, &target, &p.Classification, &p.SendLevel, &created, &updated); err != nil {
		return Project{}, err
	}
	p.TargetDate = target.String
	p.TargetOverdue = p.TargetDate != "" && p.TargetDate < s.today()
	p.CreatedAt, p.UpdatedAt = mustTime(created), mustTime(updated)
	return p, nil
}

// CreateProject は、組織 organizationID のプロジェクトを作る。
func (s *Store) CreateProject(ctx context.Context, organizationID int64, in ProjectInput) (Project, error) {
	now := s.ts()
	row := s.db.QueryRowContext(ctx, `INSERT INTO projects (organization_id, name, target_date, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
		RETURNING `+projectColumns, organizationID, in.Name, nullString(in.TargetDate), now, now)
	return s.scanProject(row)
}

// ProjectIDs は、すべての組織のプロジェクトの番号を返す（Issue #144。起動時にデータ保存先のフォルダーと突き合わせる）。
func (s *Store) ProjectIDs(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM projects`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// UpdateProject はプロジェクトの名前と目標日を変更し、変更後のプロジェクトと変わった項目の名前を返す。
func (s *Store) UpdateProject(ctx context.Context, id int64, in ProjectInput) (Project, []string, error) {
	cur, err := s.GetProject(ctx, id)
	if err != nil {
		return Project{}, nil, err
	}
	var changed []string
	if cur.Name != in.Name {
		changed = append(changed, "name")
	}
	if cur.TargetDate != in.TargetDate {
		changed = append(changed, "targetDate")
	}
	if len(changed) == 0 {
		return cur, nil, nil
	}
	row := s.db.QueryRowContext(ctx, `UPDATE projects SET name = ?, target_date = ?, updated_at = ? WHERE id = ?
		RETURNING `+projectColumns, in.Name, nullString(in.TargetDate), s.ts(), id)
	p, err := s.scanProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, nil, ErrNotFound
	}
	return p, changed, err
}

// GetProject はプロジェクトを1件返す。
func (s *Store) GetProject(ctx context.Context, id int64) (Project, error) {
	p, err := s.scanProject(s.db.QueryRowContext(ctx, `SELECT `+projectColumns+` FROM projects WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

// ListProjects は、組織 organizationID のプロジェクトを新しい順に返す。
func (s *Store) ListProjects(ctx context.Context, organizationID int64, offset, limit int) ([]Project, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects WHERE organization_id = ?`, organizationID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+projectColumns+` FROM projects WHERE organization_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, organizationID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		p, err := s.scanProject(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// DeleteProject はプロジェクトと関連レコードを削除する。ファイルの削除は呼び出し側が行う。
func (s *Store) DeleteProject(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, id)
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

// CreateUpload はアップロードの記録を残す。
func (s *Store) CreateUpload(ctx context.Context, u Upload) (Upload, error) {
	now := s.ts()
	if err := s.db.QueryRowContext(ctx, `INSERT INTO uploads
		(project_id, original_name, stored_name, kind, size_bytes, sha256, file_count, skipped_count, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id`,
		u.ProjectID, u.OriginalName, u.StoredName, u.Kind, u.SizeBytes, u.SHA256, u.FileCount, u.SkippedCount, now, now).Scan(&u.ID); err != nil {
		return Upload{}, err
	}
	u.CreatedAt = mustTime(now)
	return u, nil
}

// ListUploads はプロジェクトのアップロードを新しい順に返す。
func (s *Store) ListUploads(ctx context.Context, projectID int64, offset, limit int) ([]Upload, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM uploads WHERE project_id = ?`, projectID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, project_id, original_name, stored_name, kind, size_bytes, sha256, file_count, skipped_count, created_at
		FROM uploads WHERE project_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, projectID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Upload{}
	for rows.Next() {
		var u Upload
		var created string
		if err := rows.Scan(&u.ID, &u.ProjectID, &u.OriginalName, &u.StoredName, &u.Kind, &u.SizeBytes, &u.SHA256, &u.FileCount, &u.SkippedCount, &created); err != nil {
			return nil, 0, err
		}
		u.CreatedAt = mustTime(created)
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// DeleteUpload はプロジェクトのアップロードの記録を1件削除し、削除した記録を返す（Issue #17）。
// ファイルの削除は呼び出し側が行う。過去のスキャンの検出結果は消さない。
func (s *Store) DeleteUpload(ctx context.Context, projectID, uploadID int64) (Upload, error) {
	var u Upload
	var created string
	err := s.db.QueryRowContext(ctx, `DELETE FROM uploads WHERE id = ? AND project_id = ?
		RETURNING id, project_id, original_name, stored_name, kind, size_bytes, sha256, file_count, skipped_count, created_at`,
		uploadID, projectID).Scan(&u.ID, &u.ProjectID, &u.OriginalName, &u.StoredName, &u.Kind, &u.SizeBytes, &u.SHA256, &u.FileCount, &u.SkippedCount, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Upload{}, ErrNotFound
	}
	if err != nil {
		return Upload{}, err
	}
	u.CreatedAt = mustTime(created)
	return u, nil
}

// AddAuditLog は監査ログを1件残す。detail にシークレットや顧客コードを入れないこと。
// 誰の操作かは ctx（WithActor）から取る。
func (s *Store) AddAuditLog(ctx context.Context, action, targetType string, targetID int64, detail string) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_logs (action, target_type, target_id, detail, user_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		action, targetType, targetID, detail, actorID(ctx), now, now)
	return err
}

// ScanScope はプロジェクトのスキャンの条件（internal/scanscope の JSON。空なら条件なし）を返す（Issue #248）。
func (s *Store) ScanScope(ctx context.Context, projectID int64) (string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT scan_scope FROM projects WHERE id = ?`, projectID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return raw, err
}

// SetScanScope はプロジェクトのスキャンの条件を保存し、変わったら true を返す（Issue #248）。
// raw は呼び出し側が scanscope で検証してから渡す。
func (s *Store) SetScanScope(ctx context.Context, projectID int64, raw string) (bool, error) {
	cur, err := s.ScanScope(ctx, projectID)
	if err != nil || cur == raw {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE projects SET scan_scope = ?, updated_at = ? WHERE id = ?`, raw, s.ts(), projectID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 0 {
		return false, ErrNotFound
	}
	return true, nil
}
