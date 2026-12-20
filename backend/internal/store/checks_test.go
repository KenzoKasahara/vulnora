package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// checkViolation は、PostgreSQL の CHECK 制約の違反（SQLSTATE 23514）を表す。
const checkViolation = "23514"

// checkFixture は、CHECK 制約を足したテーブルに、正しい行を1つずつ入れる（Issue #314）。
func checkFixture(t *testing.T, ctx context.Context, s *Store) {
	t.Helper()
	const ts = "2026-01-01T00:00:00Z"
	p, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	insert := func(query string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := s.db.QueryRowContext(ctx, query+` RETURNING id`, args...).Scan(&id); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return id
	}
	insert(`INSERT INTO users (organization_id, username, password_hash, role, password_changed_at, created_at, updated_at)
		VALUES (?, 'u@example.com', 'x', 'viewer', ?, ?, ?)`, DefaultOrganizationID, ts, ts, ts)
	insert(`INSERT INTO uploads (project_id, original_name, stored_name, kind, size_bytes, sha256, file_count, skipped_count, created_at, updated_at)
		VALUES (?, 'a.zip', 'x.zip', 'zip', 1, 'h', 1, 0, ?, ?)`, p.ID, ts, ts)
	runID := insert(`INSERT INTO scan_runs (project_id, status, created_at, updated_at) VALUES (?, 'queued', ?, ?)`, p.ID, ts, ts)
	insert(`INSERT INTO scan_tasks (scan_run_id, tool, category, status, image, created_at, updated_at)
		VALUES (?, 'semgrep', 'sast', 'queued', 'i', ?, ?)`, runID, ts, ts)
	findingID := insert(`INSERT INTO findings (scan_run_id, project_id, tool, category, rule_id, title, severity, priority, created_at, updated_at)
		VALUES (?, ?, 'semgrep', 'sast', 'r', 't', 'high', 1, ?, ?)`, runID, p.ID, ts, ts)
	promptID := insert(`INSERT INTO prompts (name, version, system_text, created_at, updated_at) VALUES ('check', 1, 's', ?, ?)`, ts, ts)
	insert(`INSERT INTO ai_analyses (finding_id, project_id, prompt_id, provider, status, created_at, updated_at)
		VALUES (?, ?, ?, 'local', 'queued', ?, ?)`, findingID, p.ID, promptID, ts, ts)
	insert(`INSERT INTO priority_judgements (finding_id, project_id, status, created_at, updated_at)
		VALUES (?, ?, 'queued', ?, ?)`, findingID, p.ID, ts, ts)
	insert(`INSERT INTO ai_transmissions (project_id, finding_id, prompt_id, provider, model, classification, send_level, status,
		payload_sha256, payload_bytes, estimated_tokens, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, 'openai', 'm', 'C3', 'none', 'previewed', 'h', 1, 1, ?, ?, ?)`, p.ID, findingID, promptID, ts, ts, ts)
	trackID := insert(`INSERT INTO finding_tracks (project_id, fingerprint, created_at, updated_at) VALUES (?, 'fp', ?, ?)`, p.ID, ts, ts)
	insert(`INSERT INTO finding_events (track_id, project_id, field, actor, created_at, updated_at)
		VALUES (?, ?, 'status', 'user', ?, ?)`, trackID, p.ID, ts, ts)
	insert(`INSERT INTO documents (project_id, name, format, body, size_bytes, sha256, created_at, updated_at)
		VALUES (?, 'a.md', 'md', 'b', 1, 'h', ?, ?)`, p.ID, ts, ts)
	insert(`INSERT INTO diagrams (project_id, origin, mermaid, created_at, updated_at) VALUES (?, 'iac', 'graph TD', ?, ?)`, p.ID, ts, ts)
}

// TestCheckConstraints は、状態と区分を表す列が、コードの定数の値だけを受け付けることを確かめる（Issue #314）。
// 正しい値は、コードが使う値をすべて試す（制約が狭すぎて、アプリの書き込みを止めないことも確かめる）。
func TestCheckConstraints(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkFixture(t, ctx, s)

	bools := []any{0, 1}
	badBools := []any{2, -1}
	priorities := []any{0, 1, 2, 3}
	badPriorities := []any{-1, 4}
	aiStatuses := []any{StatusQueued, StatusRunning, StatusSucceeded, StatusFailed, StatusCanceled}
	classes := []any{ClassC0, ClassC1, ClassC2, ClassC3}
	levels := []any{LevelNone, LevelMetadata, LevelSnippet, LevelFull}
	tests := []struct {
		table, column  string
		valid, invalid []any
	}{
		{"scan_runs", "status", []any{StatusQueued, StatusRunning, StatusSucceeded, StatusPartial, StatusFailed}, []any{"done", "", StatusCanceled}},
		{"scan_runs", "kind", []any{KindScan, KindRecheck}, []any{"full", ""}},
		{"scan_tasks", "status", []any{StatusQueued, StatusRunning, StatusSucceeded, StatusFailed}, []any{StatusPartial, StatusCanceled}},
		{"ai_analyses", "status", aiStatuses, []any{StatusPartial, "cancelled"}},
		{"priority_judgements", "status", aiStatuses, []any{StatusPartial, "cancelled"}},
		{"ai_transmissions", "status", []any{TransmissionPreviewed, TransmissionConfirmed, TransmissionSent, TransmissionFailed}, []any{StatusQueued}},
		{"finding_tracks", "status", []any{TrackOpen, TrackInProgress, TrackFixed, TrackAccepted, TrackFalsePositive}, []any{"closed", "Open"}},
		{"finding_events", "actor", []any{ActorUser, ActorSystem}, []any{"ai"}},
		{"findings", "severity", []any{"critical", "high", "medium", "low", "info", "unknown"}, []any{"High", "warning"}},
		{"findings", "priority", priorities, badPriorities},
		{"finding_tracks", "priority_override", append([]any{nil}, priorities...), badPriorities},
		{"priority_judgements", "priority", append([]any{nil}, priorities...), badPriorities},
		{"users", "role", []any{RoleAdmin, RoleMember, RoleViewer}, []any{"owner", "Admin"}},
		{"projects", "classification", classes, []any{"C4", "c0"}},
		{"projects", "send_level", levels, []any{"all"}},
		{"ai_transmissions", "classification", classes, []any{"C4"}},
		{"ai_transmissions", "send_level", levels, []any{"all"}},
		{"uploads", "kind", []any{"zip", "tar.gz", "file", "git"}, []any{"tar", "rar"}},
		{"documents", "format", []any{"md", "txt"}, []any{"pdf"}},
		{"diagrams", "origin", []any{DiagramOriginRepo, DiagramOriginUpload, DiagramOriginIaC, DiagramOriginSource, "image"}, []any{"ai"}},
		{"scan_runs", "has_sbom", bools, badBools},
		{"findings", "kev", bools, badBools},
		{"diagrams", "inferred", bools, badBools},
		{"diagrams", "has_image", bools, badBools},
		{"priority_judgements", "diagram_inferred", bools, badBools},
		{"documents", "masked", bools, badBools},
		{"documents", "use_for_ai", bools, badBools},
		{"users", "disabled", bools, badBools},
		{"users", "must_change_password", bools, badBools},
		{"users", "totp_enabled", bools, badBools},
	}
	for _, tt := range tests {
		t.Run(tt.table+"."+tt.column, func(t *testing.T) {
			// テーブル名と列名は、上の固定の一覧から選ぶ。外部入力ではない。
			query := `UPDATE ` + tt.table + ` SET ` + tt.column + ` = ?` //nolint:gosec // テーブル名と列名はテストの固定の一覧から選ぶ。値はプレースホルダで渡す
			for _, v := range tt.valid {
				if _, err := s.db.ExecContext(ctx, query, v); err != nil {
					t.Errorf("%v: err = %v", v, err)
				}
			}
			want := tt.table + "_" + tt.column + "_check"
			for _, v := range tt.invalid {
				_, err := s.db.ExecContext(ctx, query, v)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != checkViolation || pgErr.ConstraintName != want {
					t.Errorf("%v: err = %v, want %s の違反", v, err, want)
				}
			}
		})
	}
}

// TestCheckConstraintsOnInsert は、範囲外の値を入れる INSERT も拒否されることを、store の関数を通して確かめる（Issue #314）。
func TestCheckConstraintsOnInsert(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	runID, err := s.CreateScanRun(ctx, p.ID, []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		f    Finding
		want string
	}{
		{"重大度", Finding{Severity: "severe", Priority: 1}, "findings_severity_check"},
		{"優先度", Finding{Severity: "high", Priority: 4}, "findings_priority_check"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.f
			f.ScanRunID, f.ProjectID, f.Tool, f.Category, f.RuleID, f.Title = runID, p.ID, "semgrep", "sast", "r", "t"
			err := s.InsertFindings(ctx, []Finding{f})
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != checkViolation || pgErr.ConstraintName != tt.want {
				t.Fatalf("err = %v, want %s の違反", err, tt.want)
			}
		})
	}
	// 失敗した INSERT は、行を残さない
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("findings = %d, err = %v", n, err)
	}
}
