package store

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store/pgtest"
)

func TestMigrateIdempotent(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.SchemaDSN(t)
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// 2回目の起動では適用済みのマイグレーションを再適用せず、データも残る
	s, err = Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != len(names) {
		t.Fatalf("schema_migrations = %d, want %d, err = %v", n, len(names), err)
	}
	if _, total, err := s.ListProjects(ctx, DefaultOrganizationID, 0, 10); err != nil || total != 1 {
		t.Fatalf("projects = %d, err = %v", total, err)
	}
}

func TestDeleteProjectCascades(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if _, err := s.CreateUpload(ctx, Upload{ProjectID: p.ID, OriginalName: "a.py", StoredName: "x.py", Kind: "file", SHA256: "h"}); err != nil {
		t.Fatal(err)
	}
	runID, err := s.CreateScanRun(ctx, p.ID, []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}})
	if err != nil {
		t.Fatal(err)
	}
	line := 1
	if err := s.InsertFindings(ctx, []Finding{{ScanRunID: runID, ProjectID: p.ID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1, StartLine: &line}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAuditLog(ctx, "project.create", "project", p.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"uploads", "scan_runs", "scan_tasks", "findings"} {
		var n int
		// テーブル名は固定の一覧から選ぶ。外部入力ではない。
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s = %d, err = %v", table, n, err)
		}
	}
	// 監査ログは残る
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit_logs = %d, err = %v", n, err)
	}
	if err := s.DeleteProject(ctx, p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestListFindingsOrderAndFilter(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	runID, _ := s.CreateScanRun(ctx, p.ID, nil)
	mk := func(cat, sev string, prio int) Finding {
		return Finding{ScanRunID: runID, ProjectID: p.ID, Tool: "t", Category: cat, RuleID: cat + sev, Title: "x", Severity: sev, Priority: prio}
	}
	_ = s.InsertFindings(ctx, []Finding{mk("sast", "low", 3), mk("sca", "critical", 0), mk("iac", "medium", 2), mk("secrets", "high", 0)})

	got, total, err := s.ListFindings(ctx, runID, FindingFilter{Limit: 10})
	if err != nil || total != 4 {
		t.Fatalf("total = %d, err = %v", total, err)
	}
	wantOrder := []string{"scacritical", "secretshigh", "iacmedium", "sastlow"}
	for i, f := range got {
		if f.RuleID != wantOrder[i] {
			t.Fatalf("order[%d] = %s, want %s", i, f.RuleID, wantOrder[i])
		}
	}
	// P0 は 0 なので、「絞り込まない」と取り違えないこと（Issue #50）
	got, total, _ = s.ListFindings(ctx, runID, FindingFilter{Priorities: []int{0}, Categories: []string{"secrets"}, Limit: 10})
	if total != 1 || got[0].RuleID != "secretshigh" {
		t.Fatalf("filter: %+v", got)
	}
	// 同じ項目の中は OR、項目の間は AND（Issue #116）
	tests := []struct {
		name   string
		filter FindingFilter
		want   []string
	}{
		{"種別を2つ", FindingFilter{Categories: []string{"sast", "iac"}}, []string{"iacmedium", "sastlow"}},
		{"優先度を2つ", FindingFilter{Priorities: []int{0, 2}}, []string{"scacritical", "secretshigh", "iacmedium"}},
		{"種別と優先度", FindingFilter{Categories: []string{"sca", "sast"}, Priorities: []int{0, 1}}, []string{"scacritical"}},
		{"対応状況を2つ", FindingFilter{Statuses: []string{TrackOpen, TrackFixed}}, wantOrder},
		{"当たらない対応状況", FindingFilter{Statuses: []string{TrackFixed, TrackAccepted}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.filter.Limit = 10
			got, total, err := s.ListFindings(ctx, runID, tt.filter)
			if err != nil || total != len(tt.want) || len(got) != len(tt.want) {
				t.Fatalf("total = %d, len = %d, err = %v", total, len(got), err)
			}
			for i, f := range got {
				if f.RuleID != tt.want[i] {
					t.Fatalf("[%d] = %s, want %s", i, f.RuleID, tt.want[i])
				}
			}
		})
	}
	r, _ := s.GetScanRun(ctx, runID)
	if r.Counts != (Counts{P0: 2, P2: 1, P3: 1, Total: 4}) {
		t.Fatalf("counts = %+v", r.Counts)
	}
}
