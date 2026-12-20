package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// foreignKeyViolation は、PostgreSQL の外部キーの違反（SQLSTATE 23503）を表す。
const foreignKeyViolation = "23503"

// TestProjectOrganizationForeignKey は、プロジェクトが無い組織を指せず、プロジェクトのある組織を消せないことを確かめる（Issue #313）。
func TestProjectOrganizationForeignKey(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	org, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	// 作った組織にはプロジェクトを作れる
	p, err := s.CreateProject(ctx, org.ID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	const missing = int64(999999)
	tests := []struct {
		name  string
		query string
		args  []any
	}{
		{"無い組織のプロジェクトを作る", `INSERT INTO projects (name, organization_id, created_at, updated_at) VALUES ('q', ?, 'x', 'x')`, []any{missing}},
		{"プロジェクトを無い組織に移す", `UPDATE projects SET organization_id = ? WHERE id = ?`, []any{missing, p.ID}},
		{"プロジェクトのある組織を消す", `DELETE FROM organizations WHERE id = ?`, []any{org.ID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.db.ExecContext(ctx, tt.query, tt.args...)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != foreignKeyViolation || pgErr.ConstraintName != "projects_organization_id_fkey" {
				t.Fatalf("err = %v, want projects_organization_id_fkey の違反", err)
			}
		})
	}
	// 拒否した操作は、何も変えていない
	var orgID int64
	if err := s.db.QueryRowContext(ctx, `SELECT organization_id FROM projects WHERE id = ?`, p.ID).Scan(&orgID); err != nil || orgID != org.ID {
		t.Fatalf("organization_id = %d, err = %v", orgID, err)
	}
}
