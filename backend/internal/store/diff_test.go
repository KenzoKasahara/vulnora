package store

import (
	"context"
	"sort"
	"testing"
)

// Issue #28: 前回のスキャンとの差分の比較基準。
// 比べる相手は直前の成功または一部失敗のスキャン（失敗したスキャンは飛ばす）。前回失敗したツールの検出と、
// fingerprint の無い検出は新規にしない。
func TestNewFindings(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	tasks := []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}, {Tool: "trivy", Category: "sca", Image: "i"}}
	mk := func(run int64, tool, rule, fp string) Finding {
		return Finding{ScanRunID: run, ProjectID: pr.ID, Tool: tool, Category: "sast", RuleID: rule, Title: "x", Severity: "low", Priority: 3, Fingerprint: fp}
	}
	finish := func(run int64, status string, toolStatus map[string]string) {
		ts, _ := s.ListScanTasks(ctx, run)
		for _, tk := range ts {
			if err := s.FinishScanTask(ctx, tk.ID, toolStatus[tk.Tool], nil, 0, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.FinishScanRun(ctx, run, status, ""); err != nil {
			t.Fatal(err)
		}
	}
	ok := map[string]string{"semgrep": StatusSucceeded, "trivy": StatusSucceeded}

	// 1回目: trivy は失敗
	run1, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	_ = s.InsertFindings(ctx, []Finding{mk(run1, "semgrep", "kept", "k"), mk(run1, "semgrep", "gone", "g")})
	finish(run1, StatusPartial, map[string]string{"semgrep": StatusSucceeded, "trivy": StatusFailed})

	// 間に失敗したスキャン（比べる相手にしない）。もしこれと比べると、2回目の検出はすべて新規になる
	failed, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	finish(failed, StatusFailed, map[string]string{"semgrep": StatusFailed, "trivy": StatusFailed})

	// 2回目
	run2, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	_ = s.InsertFindings(ctx, []Finding{
		mk(run2, "semgrep", "kept", "k"),
		mk(run2, "semgrep", "added", "a"),
		mk(run2, "trivy", "sca", "s"),   // 前回 trivy は失敗したので、新規かどうか分からない
		mk(run2, "semgrep", "nofp", ""), // fingerprint なしは比べない
	})
	finish(run2, StatusSucceeded, ok)

	prev, err := s.PreviousScanRun(ctx, run2)
	if err != nil || prev != run1 {
		t.Fatalf("prev = %d, err = %v（失敗したスキャンは飛ばす）", prev, err)
	}

	tests := []struct {
		name   string
		filter FindingFilter
		total  int
		newIDs []string // IsNew が true のルール
	}{
		{"前回と比べる", FindingFilter{PrevRunID: prev, Limit: 10}, 4, []string{"added"}},
		{"新規だけ", FindingFilter{PrevRunID: prev, OnlyNew: true, Limit: 10}, 1, []string{"added"}},
		{"新規だけを種別でも絞る", FindingFilter{PrevRunID: prev, OnlyNew: true, Categories: []string{"sca"}, Limit: 10}, 0, nil},
		{"前回なし", FindingFilter{Limit: 10}, 4, nil},
		{"前回なしで新規だけ", FindingFilter{OnlyNew: true, Limit: 10}, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, total, err := s.ListFindings(ctx, run2, tt.filter)
			if err != nil {
				t.Fatal(err)
			}
			if total != tt.total || len(got) != tt.total {
				t.Fatalf("total = %d, len = %d, want %d", total, len(got), tt.total)
			}
			var newIDs []string
			for _, f := range got {
				if f.IsNew {
					newIDs = append(newIDs, f.RuleID)
				}
			}
			sort.Strings(newIDs)
			if len(newIDs) != len(tt.newIDs) || (len(newIDs) > 0 && newIDs[0] != tt.newIDs[0]) {
				t.Fatalf("new = %v, want %v", newIDs, tt.newIDs)
			}
		})
	}

	if n, err := s.CountNewFindings(ctx, run2, prev); err != nil || n != 1 {
		t.Fatalf("CountNewFindings = %d, err = %v", n, err)
	}
	if _, n, err := s.MissingFindings(ctx, run2, prev, 0, 1); err != nil || n != 1 {
		t.Fatalf("missing = %d, err = %v", n, err)
	}

	// 3回目（前回 = 2回目、trivy も成功）: 同じ検出だけなら新規は 0
	run3, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	_ = s.InsertFindings(ctx, []Finding{mk(run3, "semgrep", "kept", "k"), mk(run3, "trivy", "sca", "s"), mk(run3, "trivy", "sca2", "s2")})
	finish(run3, StatusSucceeded, ok)
	if n, err := s.CountNewFindings(ctx, run3, run2); err != nil || n != 1 {
		t.Fatalf("3回目の新規 = %d, err = %v（前回成功した trivy の新しい検出だけ）", n, err)
	}
}
