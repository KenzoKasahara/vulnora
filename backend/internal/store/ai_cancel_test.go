package store

import (
	"context"
	"errors"
	"testing"
)

// TestCancelStateTransitions は、中止（Issue #140）の状態遷移を確かめる。
// 中止できるのは待機中と実行中だけで、中止したものは、あとから成功にも失敗にもならない。
func TestCancelStateTransitions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	run, _ := s.CreateScanRun(ctx, pr.ID, nil)
	if err := s.InsertFindings(ctx, []Finding{{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "r", Title: "x", Severity: "high", Priority: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsurePrompt(ctx, "finding-analysis", "system"); err != nil {
		t.Fatal(err)
	}
	prompt, err := s.LatestPrompt(ctx, "finding-analysis")
	if err != nil {
		t.Fatal(err)
	}
	status := func(id int64) string {
		a, err := s.GetAnalysis(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return a.Status
	}

	t.Run("待機中を中止すると始められない", func(t *testing.T) {
		id, err := s.CreateAnalysis(ctx, 1, prompt.ID, "local")
		if err != nil {
			t.Fatal(err)
		}
		if ids, err := s.CancelFindingAnalyses(ctx, 1); err != nil || len(ids) != 1 || ids[0] != id {
			t.Fatalf("ids = %v, %v", ids, err)
		}
		if err := s.StartAnalysis(ctx, id, prompt.ID, "m"); !errors.Is(err, ErrNotQueued) {
			t.Fatalf("StartAnalysis: %v", err)
		}
		if err := s.FailAnalysis(ctx, id, "x", 0, 0); err != nil || status(id) != StatusCanceled {
			t.Fatalf("失敗で上書きした: %s, %v", status(id), err)
		}
	})

	t.Run("実行中を中止すると成功を保存しない", func(t *testing.T) {
		id, err := s.CreateAnalysis(ctx, 1, prompt.ID, "local")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartAnalysis(ctx, id, prompt.ID, "m"); err != nil {
			t.Fatal(err)
		}
		if ids, err := s.CancelRunAnalyses(ctx, run); err != nil || len(ids) != 1 {
			t.Fatalf("ids = %v, %v", ids, err)
		}
		if err := s.FinishAnalysis(ctx, id, AnalysisResult{Summary: "s"}); !errors.Is(err, ErrNotRunning) {
			t.Fatalf("FinishAnalysis: %v", err)
		}
		if a, _ := s.GetAnalysis(ctx, id); a.Status != StatusCanceled || a.Summary != "" {
			t.Fatalf("analysis = %+v", a)
		}
	})

	t.Run("終わったものは中止しない", func(t *testing.T) {
		id, err := s.CreateAnalysis(ctx, 1, prompt.ID, "local")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartAnalysis(ctx, id, prompt.ID, "m"); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishAnalysis(ctx, id, AnalysisResult{Summary: "s"}); err != nil {
			t.Fatal(err)
		}
		if ids, err := s.CancelFindingAnalyses(ctx, 1); err != nil || len(ids) != 0 || status(id) != StatusSucceeded {
			t.Fatalf("ids = %v, %v, status = %s", ids, err, status(id))
		}
	})

	t.Run("判定も同じ", func(t *testing.T) {
		id, err := s.CreateJudgement(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartJudgement(ctx, id, "nimble"); err != nil {
			t.Fatal(err)
		}
		if ids, err := s.CancelFindingJudgements(ctx, 1); err != nil || len(ids) != 1 {
			t.Fatalf("ids = %v, %v", ids, err)
		}
		if err := s.FinishJudgement(ctx, id, JudgementResult{Priority: 0}); !errors.Is(err, ErrNotRunning) {
			t.Fatalf("FinishJudgement: %v", err)
		}
		if err := s.FailJudgement(ctx, id, "x", 0); err != nil {
			t.Fatal(err)
		}
		j, err := s.GetJudgement(ctx, id)
		if err != nil || j.Status != StatusCanceled || j.Priority != nil {
			t.Fatalf("judgement = %+v, %v", j, err)
		}
		// 待機中を中止すると始められない。
		id2, err := s.CreateJudgement(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CancelRunJudgements(ctx, run); err != nil {
			t.Fatal(err)
		}
		if err := s.StartJudgement(ctx, id2, "nimble"); !errors.Is(err, ErrNotQueued) {
			t.Fatalf("StartJudgement: %v", err)
		}
	})
}
