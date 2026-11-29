package store

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
)

// Issue #248: 条件のあるスキャンの差分の比較基準。
// 両方の回の条件の中にあるファイルの検出だけを比べる。今回の条件の外になった前回の検出は「消えた」にせず、対象外として数える。
// 前回の条件の外にあったファイルの検出は「新規」にしない。今回の条件で外したツールの検出も、消えたにせず対象外として数える。
// Secrets は外せないので（2026-11-27 の決定）、ツールを外す例には SCA（trivy）を使う。
func TestDiffWithScope(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	all := []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}, {Tool: "trivy", Category: "sca", Image: "i"}}
	mk := func(run int64, tool, path, fp string) Finding {
		return Finding{ScanRunID: run, ProjectID: pr.ID, Tool: tool, Category: "sast", RuleID: fp, Title: "x", Severity: "low", Priority: 3, FilePath: path, Fingerprint: fp}
	}
	scope := func(include, exclude []string) RunScope {
		t.Helper()
		sc, msg := scanscope.Normalize(scanscope.Scope{Include: include, Exclude: exclude, Tools: scanscope.AllTools})
		if msg != "" {
			t.Fatal(msg)
		}
		inc, exc := sc.Regexps()
		return RunScope{Raw: scanscope.Encode(sc), IncludeRe: inc, ExcludeRe: exc}
	}
	run := func(sc RunScope, tasks []NewTask, fs ...Finding) int64 {
		t.Helper()
		id, err := s.CreateScanRunFor(ctx, pr.ID, "u1", sc, tasks)
		if err != nil {
			t.Fatal(err)
		}
		for i := range fs {
			fs[i].ScanRunID = id
		}
		if err := s.InsertFindings(ctx, fs); err != nil {
			t.Fatal(err)
		}
		ts, _ := s.ListScanTasks(ctx, id)
		for _, tk := range ts {
			if err := s.FinishScanTask(ctx, tk.ID, StatusSucceeded, nil, 0, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.FinishScanRun(ctx, id, StatusSucceeded, ""); err != nil {
			t.Fatal(err)
		}
		return id
	}
	diff := func(cur, prev int64) (newRules, missingRules []string, outOfScope int) {
		t.Helper()
		got, _, err := s.ListFindings(ctx, cur, FindingFilter{PrevRunID: prev, OnlyNew: true, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range got {
			newRules = append(newRules, f.RuleID)
		}
		n, err := s.CountNewFindings(ctx, cur, prev)
		if err != nil || n != len(newRules) {
			t.Fatalf("CountNewFindings = %d, 一覧 = %d, err = %v", n, len(newRules), err)
		}
		missing, total, err := s.MissingFindings(ctx, cur, prev, 0, 100)
		if err != nil || total != len(missing) {
			t.Fatalf("MissingFindings: total = %d, len = %d, err = %v", total, len(missing), err)
		}
		for _, f := range missing {
			missingRules = append(missingRules, f.RuleID)
		}
		if outOfScope, err = s.OutOfScopeCount(ctx, cur, prev); err != nil {
			t.Fatal(err)
		}
		sort.Strings(newRules)
		sort.Strings(missingRules)
		return newRules, missingRules, outOfScope
	}

	// 1回目: 条件なし。
	run1 := run(RunScope{}, all,
		mk(0, "semgrep", "u1/src/a.go", "src-kept"),
		mk(0, "semgrep", "u1/src/b.go", "src-gone"),
		mk(0, "semgrep", "u1/docs/c.md", "docs"),
		mk(0, "semgrep", "u1/src/testdata/d.go", "testdata"),
		mk(0, "semgrep", "", "nopath"), // パスのない検出は、いつも条件の中
		mk(0, "trivy", "u1/src/key.txt", "secret"),
	)
	// 2回目: src/ だけ、testdata は除く。trivy（SCA）は動かさない。版を置き換えて u2 になっても、u2/ を除いて当てる。
	narrow := scope([]string{"src/"}, []string{"**/testdata/"})
	run2 := run(narrow, all[:1],
		mk(0, "semgrep", "u2/src/a.go", "src-kept"),
		mk(0, "semgrep", "u2/src/new.go", "src-new"),
		mk(0, "semgrep", "", "nopath"),
	)
	newRules, missingRules, out := diff(run2, run1)
	if !slices.Equal(newRules, []string{"src-new"}) {
		t.Errorf("狭めた回の新規 = %v", newRules)
	}
	if !slices.Equal(missingRules, []string{"src-gone"}) {
		t.Errorf("狭めた回の消えた = %v（条件の外の docs と testdata、動かさなかった trivy は入れない）", missingRules)
	}
	if out != 3 {
		t.Errorf("狭めた回の対象外 = %d, want 3（docs、testdata、secret）", out)
	}
	// 一覧の新規の印（OnlyNew を付けない CASE の経路）も同じ基準になる。
	all2, _, err := s.ListFindings(ctx, run2, FindingFilter{PrevRunID: run1, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all2 {
		if f.IsNew != (f.RuleID == "src-new") {
			t.Errorf("一覧の新規の印: %s = %v", f.RuleID, f.IsNew)
		}
	}

	// 3回目: 条件なしに戻す。前回の条件の外だったファイルの検出は、新規にしない。
	run3 := run(RunScope{}, all,
		mk(0, "semgrep", "u3/src/a.go", "src-kept"),
		mk(0, "semgrep", "u3/docs/c.md", "docs"),
		mk(0, "semgrep", "u3/src/testdata/d.go", "testdata"),
		mk(0, "trivy", "u3/src/key.txt", "secret"),
	)
	newRules, missingRules, out = diff(run3, run2)
	if len(newRules) != 0 {
		t.Errorf("広げた回の新規 = %v（前回の条件の外だった docs と testdata は新規にしない。trivy は前回動かしていない）", newRules)
	}
	if !slices.Equal(missingRules, []string{"nopath", "src-new"}) {
		t.Errorf("広げた回の消えた = %v", missingRules)
	}
	if out != 0 {
		t.Errorf("広げた回の対象外 = %d", out)
	}

	// 失敗したツールと条件の組み合わせ: 今回 semgrep が失敗した回では、条件の中の前回の検出は「消えた」にも「対象外」にもせず、
	// 条件の外の前回の検出は「対象外」に数える（条件で外したため）。
	failedID, err := s.CreateScanRunFor(ctx, pr.ID, "u1", narrow, all)
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := s.ListScanTasks(ctx, failedID)
	for _, tk := range ts {
		st := StatusSucceeded
		if tk.Tool == "semgrep" {
			st = StatusFailed
		}
		_ = s.FinishScanTask(ctx, tk.ID, st, nil, 0, "")
	}
	_ = s.FinishScanRun(ctx, failedID, StatusPartial, "")
	newRules, missingRules, out = diff(failedID, run3)
	// 前回（run3）: src-kept（中）、docs（外）、testdata（除外）、secret（trivy は成功したので、消えた）
	if len(newRules) != 0 || !slices.Equal(missingRules, []string{"secret"}) || out != 2 {
		t.Errorf("失敗したツールと条件: 新規 = %v, 消えた = %v, 対象外 = %d（want 2: docs、testdata）", newRules, missingRules, out)
	}

	// 条件のない回では、ツールの構成が前回と違っても（版を上げてツールが変わったなど）、対象外に数えない。
	noScope := run(RunScope{}, all[:1], mk(0, "semgrep", "u5/src/a.go", "src-kept"))
	if _, _, out := diff(noScope, run3); out != 0 {
		t.Errorf("条件のない回でツールが違う: 対象外 = %d, want 0", out)
	}

	// 条件なし同士は、いままでと同じ結果（対象外は 0）。
	run4 := run(RunScope{}, all, mk(0, "semgrep", "u4/docs/c.md", "docs"), mk(0, "semgrep", "u4/x.go", "x"))
	newRules, missingRules, out = diff(run4, run3)
	if !slices.Equal(newRules, []string{"x"}) || !slices.Equal(missingRules, []string{"secret", "src-kept", "testdata"}) || out != 0 {
		t.Errorf("条件なし同士: 新規 = %v, 消えた = %v, 対象外 = %d", newRules, missingRules, out)
	}
}

// Issue #248: スキャンに条件の写しを残し、API では JSON として返す。条件なしは nil。再照合は元のスキャンの条件を写す。
func TestScanRunScope(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	const raw = `{"include":["src/"],"exclude":[],"tools":["sca","secrets"]}`
	id, err := s.CreateScanRunFor(ctx, pr.ID, "u1", RunScope{Raw: raw, IncludeRe: "^(?:src/.*)$"}, []NewTask{{Tool: "trivy", Category: "sca", Image: "i"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.GetScanRun(ctx, id)
	if err != nil || string(r.Scope) != raw {
		t.Fatalf("Scope = %s, err = %v", r.Scope, err)
	}
	plain, _ := s.CreateScanRun(ctx, pr.ID, nil)
	if r, _ := s.GetScanRun(ctx, plain); r.Scope != nil || r.ScopeIncludeRe != "" || r.ScopeExcludeRe != "" {
		t.Fatalf("条件なし（マイグレーション 0019、0020 の既定値）: %s, %q, %q", r.Scope, r.ScopeIncludeRe, r.ScopeExcludeRe)
	}
	_ = s.FinishScanRun(ctx, plain, StatusFailed, "")

	// 再照合は元のスキャンの条件（正規表現も）を写す。
	ts, _ := s.ListScanTasks(ctx, id)
	_ = s.FinishScanTask(ctx, ts[0].ID, StatusSucceeded, nil, 0, "")
	_ = s.FinishScanRun(ctx, id, StatusSucceeded, "")
	_ = s.SetScanRunSBOM(ctx, id)
	re, err := s.CreateRecheckRun(ctx, id, "trivy", "i2")
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := s.GetScanRun(ctx, re)
	var inc string
	_ = s.db.QueryRowContext(ctx, `SELECT scope_include_re FROM scan_runs WHERE id = ?`, re).Scan(&inc)
	if string(rr.Scope) != raw || inc != "^(?:src/.*)$" {
		t.Fatalf("再照合の条件 = %s, %q", rr.Scope, inc)
	}
}
