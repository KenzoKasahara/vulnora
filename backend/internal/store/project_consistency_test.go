package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// 子のテーブルの project_id が、親の行の project_id と食い違わないことを確かめる（Issue #321）。
// project_id は親からたどれる値の写しで、DB では食い違いを止めていない（0023 のコメント）。食い違うと、ほかの組織の行とつながりうる。

// childMismatches は、子のテーブルごとに、親と project_id が食い違う行を数える SQL。
var childMismatches = map[string]string{
	"findings":    `SELECT COUNT(*) FROM findings c JOIN scan_runs p ON p.id = c.scan_run_id WHERE c.project_id <> p.project_id`,
	"ai_analyses": `SELECT COUNT(*) FROM ai_analyses c JOIN findings p ON p.id = c.finding_id WHERE c.project_id <> p.project_id`,
	"priority_judgements": `SELECT COUNT(*) FROM priority_judgements c JOIN findings p ON p.id = c.finding_id
		WHERE c.project_id <> p.project_id`,
	"finding_events": `SELECT COUNT(*) FROM finding_events c JOIN finding_tracks p ON p.id = c.track_id WHERE c.project_id <> p.project_id`,
	"ai_transmissions": `SELECT COUNT(*) FROM ai_transmissions c JOIN findings p ON p.id = c.finding_id
		WHERE c.project_id <> p.project_id`,
}

// TestChildProjectIDFollowsParent は、子の行を作る store の関数を、2つ目の組織のプロジェクトで一通り呼び、
// どの行も親と同じ project_id になることを確かめる。
func TestChildProjectIDFollowsParent(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	other, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	// 既定の組織にも行を置き、番号の取り違えが起きれば別のプロジェクトを指すようにする
	pa, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := s.CreateProject(ctx, other.ID, ProjectInput{Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	runA, err := s.CreateScanRun(ctx, pa.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFindings(ctx, []Finding{finding(runA, pa.ID, "a")}); err != nil {
		t.Fatal(err)
	}

	// findings（InsertFindings）と finding_tracks
	runB, err := s.CreateScanRun(ctx, pb.ID, []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFindings(ctx, []Finding{finding(runB, pb.ID, "b1"), finding(runB, pb.ID, "b2")}); err != nil {
		t.Fatal(err)
	}
	ids := findingIDs(t, s, runB)
	// findings（CreateRecheckRun の写し）
	if err := s.FinishScanRun(ctx, runB, StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetScanRunSBOM(ctx, runB); err != nil {
		t.Fatal(err)
	}
	recheckB, err := s.CreateRecheckRun(ctx, runB, "trivy", "i")
	if err != nil {
		t.Fatal(err)
	}

	// ai_transmissions と ai_analyses（ConfirmTransmission）
	if err := s.EnsurePrompt(ctx, "finding_analysis", "sys"); err != nil {
		t.Fatal(err)
	}
	prompt, err := s.LatestPrompt(ctx, "finding_analysis")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.CreateTransmission(ctx, NewTransmission{ProjectID: pb.ID, FindingID: ids[1], PromptID: prompt.ID, UserID: 1,
		Provider: "openai", Model: "m", Classification: ClassC1, SendLevel: LevelSnippet, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmTransmission(ctx, tr.ID); err != nil {
		t.Fatal(err)
	}
	// ai_analyses（CreateAnalysis、EnqueueRunAnalyses）
	if _, err := s.CreateAnalysis(ctx, ids[0], prompt.ID, "local"); err != nil {
		t.Fatal(err)
	}
	// 再照合のスキャンに写した検出結果には、まだ解析が無い
	if n, err := s.EnqueueRunAnalyses(ctx, recheckB, PriorityMax, prompt.ID, "local", 10); err != nil || n == 0 {
		t.Fatalf("登録 = %d, err = %v", n, err)
	}
	// priority_judgements（CreateJudgement、EnqueueRunJudgements）
	if _, err := s.CreateJudgement(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRunJudgements(ctx, runB, PriorityMax, 10); err != nil {
		t.Fatal(err)
	}
	// finding_events（UpdateTrack、ExpireExceptions）
	var trackID int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM finding_tracks WHERE project_id = ? AND fingerprint = 'b1'`, pb.ID).Scan(&trackID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UpdateTrack(ctx, trackID, TrackInput{Status: TrackInProgress}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE finding_tracks SET status = ?, status_reason = 'r', exception_expires_on = '2000-01-01'
		WHERE project_id = ? AND fingerprint = 'b2'`, TrackAccepted, pb.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ExpireExceptions(ctx); err != nil || n != 1 {
		t.Fatalf("期限切れ = %d, err = %v", n, err)
	}

	for table, query := range childMismatches {
		// 2つ目のプロジェクトに行ができていること（試したことになっていること）と、食い違う行が無いこと
		// テーブル名は、上の固定の一覧から選ぶ。外部入力ではない。
		var made, bad int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE project_id = ?`, pb.ID).Scan(&made); err != nil || made == 0 {
			t.Errorf("%s: プロジェクト b の行 = %d, err = %v", table, made, err)
		}
		if err := s.db.QueryRowContext(ctx, query).Scan(&bad); err != nil || bad != 0 {
			t.Errorf("%s: 親と食い違う行 = %d, err = %v", table, bad, err)
		}
	}
}

// TestRejectProjectMismatch は、project_id を引数で受け取る関数が、親と食い違う値を拒否し、何も保存しないことを確かめる。
func TestRejectProjectMismatch(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pa, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	// 食い違わせる先は、ほかの組織のプロジェクトにする（ほかの組織の行とつながることを防ぐのが目的）
	other, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := s.CreateProject(ctx, other.ID, ProjectInput{Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	runA, err := s.CreateScanRun(ctx, pa.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFindings(ctx, []Finding{finding(runA, pa.ID, "a")}); err != nil {
		t.Fatal(err)
	}
	findingA := findingIDs(t, s, runA)[0]
	if err := s.EnsurePrompt(ctx, "finding_analysis", "sys"); err != nil {
		t.Fatal(err)
	}
	prompt, err := s.LatestPrompt(ctx, "finding_analysis")
	if err != nil {
		t.Fatal(err)
	}
	transmission := func(projectID, findingID int64) error {
		_, err := s.CreateTransmission(ctx, NewTransmission{ProjectID: projectID, FindingID: findingID, PromptID: prompt.ID, UserID: 1,
			Provider: "openai", Model: "m", Classification: ClassC1, SendLevel: LevelSnippet, ExpiresAt: time.Now().Add(time.Hour)})
		return err
	}
	const missing = int64(999999)
	tests := []struct {
		name string
		call func() error
		want error
	}{
		{"検出結果を、ほかのプロジェクトのスキャンに入れる", func() error {
			return s.InsertFindings(ctx, []Finding{finding(runA, pb.ID, "x")})
		}, ErrProjectMismatch},
		{"正しい行のあとに食い違う行がある", func() error {
			return s.InsertFindings(ctx, []Finding{finding(runA, pa.ID, "y"), finding(runA, pb.ID, "z")})
		}, ErrProjectMismatch},
		{"無いスキャンに入れる", func() error {
			return s.InsertFindings(ctx, []Finding{finding(missing, pa.ID, "w")})
		}, ErrNotFound},
		{"送信ログを、ほかのプロジェクトの検出結果に作る", func() error { return transmission(pb.ID, findingA) }, ErrProjectMismatch},
		{"送信ログを、無い検出結果に作る", func() error { return transmission(pa.ID, missing) }, ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.call(); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
	// 拒否した呼び出しは、どのテーブルにも行を残さない（最初に入れた検出結果と管理情報の1件ずつだけ）
	// テーブル名は、固定の一覧から選ぶ。外部入力ではない。
	for table, want := range map[string]int{"findings": 1, "finding_tracks": 1, "ai_transmissions": 0} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != want {
			t.Errorf("%s = %d, want %d, err = %v", table, n, want, err)
		}
	}
}

// finding は、テスト用の検出結果を作る。fingerprint ごとに管理情報（finding_tracks）ができる。
func finding(runID, projectID int64, fingerprint string) Finding {
	return Finding{ScanRunID: runID, ProjectID: projectID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t",
		Severity: "high", Priority: 1, Fingerprint: fingerprint}
}

// findingIDs は、スキャンの検出結果の番号を、小さい順に返す。
func findingIDs(t *testing.T, s *Store, runID int64) []int64 {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), `SELECT id FROM findings WHERE scan_run_id = ? ORDER BY id`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}
