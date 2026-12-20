package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// auditOrgOf は、監査ログの行の組織を返す。NULL なら Valid が false。
func auditOrgOf(t *testing.T, s *Store, action string) sql.NullInt64 {
	t.Helper()
	var org sql.NullInt64
	if err := s.db.QueryRowContext(context.Background(), `SELECT organization_id FROM audit_logs WHERE action = ?`, action).Scan(&org); err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	return org
}

// TestAuditLogOrganization は、監査ログを書くときに組織が決まることを確かめる（Issue #332）。
// 操作した人の組織を優先し、いなければ対象の組織、どちらでも決まらなければ NULL。
func TestAuditLogOrganization(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	org2, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	admin2, err := s.CreateUser(ctx, org2.ID, "admin2@example.com", "!", RoleAdmin, false)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.CreateProject(ctx, org2.ID, ProjectInput{Name: "p2"})
	if err != nil {
		t.Fatal(err)
	}
	run2, err := s.CreateScanRun(ctx, p2.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	write := func(ctx context.Context, action, targetType string, targetID int64) {
		t.Helper()
		if err := s.AddAuditLog(ctx, action, targetType, targetID, ""); err != nil {
			t.Fatal(err)
		}
	}
	// 操作した人がいる: その人の組織（対象が設定で、組織を持たなくても決まる）。
	write(WithActor(ctx, admin2.ID), "t.actor_settings", "settings", 0)
	// 操作した人がいない: 対象の組織。
	write(ctx, "t.project", "project", p2.ID)
	write(ctx, "t.scan_run", "scan_run", run2)
	write(ctx, "t.user", "user", admin2.ID)
	// どちらでも決まらない: NULL。
	write(ctx, "t.settings", "settings", 0)
	write(ctx, "t.missing_project", "project", 999999)

	for _, tt := range []struct {
		action string
		want   sql.NullInt64
	}{
		{"t.actor_settings", sql.NullInt64{Int64: org2.ID, Valid: true}},
		{"t.project", sql.NullInt64{Int64: org2.ID, Valid: true}},
		{"t.scan_run", sql.NullInt64{Int64: org2.ID, Valid: true}},
		{"t.user", sql.NullInt64{Int64: org2.ID, Valid: true}},
		{"t.settings", sql.NullInt64{}},
		{"t.missing_project", sql.NullInt64{}},
	} {
		if got := auditOrgOf(t, s, tt.action); got != tt.want {
			t.Errorf("%s: organization_id = %+v, want %+v", tt.action, got, tt.want)
		}
	}
}

// TestListAuditLogs は、組織で絞ること、絞り込み、消した利用者の扱い、ページ分けを確かめる（Issue #332）。
func TestListAuditLogs(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	org2, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := s.CreateUser(ctx, DefaultOrganizationID, "alice@example.com", "!", RoleAdmin, false)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateUser(ctx, DefaultOrganizationID, "bob@example.com", "!", RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := s.CreateUser(ctx, org2.ID, "outsider@example.com", "!", RoleAdmin, false)
	if err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	add := func(at time.Time, actor int64, action, targetType string) {
		t.Helper()
		s.now = func() time.Time { return at }
		c := ctx
		if actor > 0 {
			c = WithActor(ctx, actor)
		}
		if err := s.AddAuditLog(c, action, targetType, 0, "d"); err != nil {
			t.Fatal(err)
		}
	}
	add(base, alice.ID, "auth.login", "settings")
	add(base.Add(time.Hour), bob.ID, "project.create", "settings")
	add(base.Add(2*time.Hour), 0, "settings.secret_key_rotate", "settings") // 組織が決まらない
	add(base.Add(3*time.Hour), outsider.ID, "auth.login", "settings")       // ほかの組織
	// 端数の秒を持つ時刻（文字列の比較では順番を誤る形）。
	add(base.Add(4*time.Hour+500*time.Millisecond), alice.ID, "auth.logout", "settings")

	actions := func(list []AuditLog) []string {
		out := make([]string, len(list))
		for i, a := range list {
			out[i] = a.Action
		}
		return out
	}
	ptr := func(t time.Time) *time.Time { return &t }

	tests := []struct {
		name string
		f    AuditFilter
		want []string
	}{
		{"組織のものと、組織の決まらないものを新しい順に", AuditFilter{}, []string{"auth.logout", "settings.secret_key_rotate", "project.create", "auth.login"}},
		{"操作の先頭で絞る", AuditFilter{ActionPrefix: "auth."}, []string{"auth.logout", "auth.login"}},
		{"操作の名前で絞る", AuditFilter{ActionPrefix: "auth.login"}, []string{"auth.login"}},
		{"_ は任意の1文字に当たらない", AuditFilter{ActionPrefix: "auth_"}, []string{}},
		{"利用者で絞る", AuditFilter{UserID: bob.ID}, []string{"project.create"}},
		{"ほかの組織の利用者で絞っても出ない", AuditFilter{UserID: outsider.ID}, []string{}},
		{"期間（from 以上、to 未満）", AuditFilter{From: ptr(base.Add(time.Hour)), To: ptr(base.Add(2 * time.Hour))}, []string{"project.create"}},
		{"端数の秒を持つ時刻も、境界を正しく比べる", AuditFilter{From: ptr(base.Add(4 * time.Hour))}, []string{"auth.logout"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, total, err := s.ListAuditLogs(ctx, DefaultOrganizationID, tt.f, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			got := actions(list)
			if total != len(tt.want) || len(got) != len(tt.want) {
				t.Fatalf("got %v (total %d), want %v", got, total, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}

	// ページ分け: 合計は全体の件数のまま。
	list, total, err := s.ListAuditLogs(ctx, DefaultOrganizationID, AuditFilter{}, 1, 2)
	if err != nil || total != 4 || len(list) != 2 || list[0].Action != "settings.secret_key_rotate" {
		t.Fatalf("ページ分け: %v, total %d, err %v", actions(list), total, err)
	}

	// 利用者の名前。組織の決まらない行は利用者が無い。消した利用者は番号だけが残る。
	if err := s.DeleteUser(ctx, DefaultOrganizationID, bob.ID); err != nil {
		t.Fatal(err)
	}
	list, _, err = s.ListAuditLogs(ctx, DefaultOrganizationID, AuditFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	byAction := map[string]AuditLog{}
	for _, a := range list {
		byAction[a.Action] = a
	}
	if a := byAction["auth.login"]; a.Username == nil || *a.Username != "alice@example.com" || a.UserID == nil || *a.UserID != alice.ID {
		t.Errorf("auth.login の利用者: %+v", a)
	}
	if a := byAction["project.create"]; a.Username != nil || a.UserID == nil || *a.UserID != bob.ID {
		t.Errorf("消した利用者: %+v", a)
	}
	if a := byAction["settings.secret_key_rotate"]; a.Username != nil || a.UserID != nil {
		t.Errorf("利用者によらない操作: %+v", a)
	}

	// ほかの組織からは、その組織のものと、組織の決まらないものだけが見える。
	list, _, err = s.ListAuditLogs(ctx, org2.ID, AuditFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(list); len(got) != 2 || got[0] != "auth.login" || got[1] != "settings.secret_key_rotate" || list[0].Username == nil || *list[0].Username != "outsider@example.com" {
		t.Fatalf("ほかの組織: %v", got)
	}
}

// TestAuditLogOrganizationMigration は、0024 が既存の監査ログを既定の組織で埋めることを確かめる。
// 0024 を当てる前の形に戻して行を入れ、マイグレーションを当て直す。
func TestAuditLogOrganizationMigration(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range []string{
		`ALTER TABLE audit_logs DROP COLUMN organization_id`,
		`DELETE FROM schema_migrations WHERE version = '0024_audit_logs_organization'`,
		`INSERT INTO audit_logs (action, target_type, target_id, detail, created_at, updated_at) VALUES ('old.no_user', 'settings', 0, '', 'x', 'x')`,
		`INSERT INTO audit_logs (action, target_type, target_id, detail, user_id, created_at, updated_at) VALUES ('old.deleted_user', 'user', 999, '', 999, 'x', 'x')`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"old.no_user", "old.deleted_user"} {
		if got := auditOrgOf(t, s, action); got != (sql.NullInt64{Int64: DefaultOrganizationID, Valid: true}) {
			t.Errorf("%s: organization_id = %+v, want 1", action, got)
		}
	}
	// 無い組織は指せない（外部キー）。
	if _, err := s.db.ExecContext(ctx, `UPDATE audit_logs SET organization_id = 999999`); err == nil {
		t.Fatal("無い組織を指せた")
	}
}
