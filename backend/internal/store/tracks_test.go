package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := openFor(t, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func p(i int) *int { return &i }

func TestValidateTrackInput(t *testing.T) {
	const today = "2026-11-11"
	open := Track{Status: TrackOpen}
	overridden := Track{Status: TrackOpen, PriorityOverride: p(1), PriorityReason: "r"}
	accepted := Track{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: "2026-11-01"}
	tests := []struct {
		name    string
		cur     Track
		in      TrackInput
		wantErr string // 空ならエラーなし。そうでなければメッセージに含まれる文字列
	}{
		{"未対応から対応中", open, TrackInput{Status: TrackInProgress}, ""},
		{"対応中から修正済み", Track{Status: TrackInProgress}, TrackInput{Status: TrackFixed}, ""},
		{"修正済みから未対応に戻す", Track{Status: TrackFixed}, TrackInput{Status: TrackOpen}, ""},
		{"例外には理由が必要", open, TrackInput{Status: TrackAccepted}, "理由が必要"},
		{"例外の理由が空白だけ", open, TrackInput{Status: TrackAccepted, StatusReason: "  \n"}, "理由が必要"},
		{"例外（理由あり）", open, TrackInput{Status: TrackAccepted, StatusReason: "社内のみ"}, ""},
		{"誤検出には理由が必要", open, TrackInput{Status: TrackFalsePositive}, "理由が必要"},
		{"誤検出（理由あり）", open, TrackInput{Status: TrackFalsePositive, StatusReason: "テストコード"}, ""},
		{"不明なステータス", open, TrackInput{Status: "done"}, "status が不正"},
		{"空のステータス", open, TrackInput{}, "status が不正"},
		{"例外の有効期限（今日）", open, TrackInput{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: today}, ""},
		{"例外の有効期限（過去）", open, TrackInput{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: "2026-11-10"}, "過去の日付"},
		{"過去の有効期限でも変えなければよい", accepted, TrackInput{Status: TrackAccepted, StatusReason: "r2", ExceptionExpiresOn: "2026-11-01"}, ""},
		{"例外以外に有効期限", open, TrackInput{Status: TrackInProgress, ExceptionExpiresOn: "2026-12-01"}, "例外のときだけ"},
		{"有効期限の形式", open, TrackInput{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: "2026/12/01"}, "YYYY-MM-DD"},
		{"有効期限の存在しない日", open, TrackInput{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: "2026-02-30"}, "YYYY-MM-DD"},
		{"対応期限（過去も可）", open, TrackInput{Status: TrackOpen, DueOn: "2026-01-01"}, ""},
		{"対応期限の形式", open, TrackInput{Status: TrackOpen, DueOn: "11/30"}, "YYYY-MM-DD"},
		{"優先度の上書きには理由が必要", open, TrackInput{Status: TrackOpen, PriorityOverride: p(0)}, "理由が必要"},
		{"優先度の上書き（P0、理由あり）", open, TrackInput{Status: TrackOpen, PriorityOverride: p(0), PriorityReason: "本番で公開"}, ""},
		{"同じ上書きのままなら理由は問わない", overridden, TrackInput{Status: TrackInProgress, PriorityOverride: p(1)}, ""},
		{"上書きの値を変えるなら理由が必要", overridden, TrackInput{Status: TrackOpen, PriorityOverride: p(2)}, "理由が必要"},
		{"上書きをやめる", overridden, TrackInput{Status: TrackOpen}, ""},
		{"優先度の範囲（-1）", open, TrackInput{Status: TrackOpen, PriorityOverride: p(-1), PriorityReason: "r"}, "0〜3"},
		{"優先度の範囲（4）", open, TrackInput{Status: TrackOpen, PriorityOverride: p(4), PriorityReason: "r"}, "0〜3"},
		{"メモの長さ", open, TrackInput{Status: TrackOpen, Note: strings.Repeat("あ", MaxTrackNoteLen+1)}, "文字以内"},
		{"メモの長さ（上限ちょうど）", open, TrackInput{Status: TrackOpen, Note: strings.Repeat("あ", MaxTrackNoteLen)}, ""},
		{"理由の長さ", open, TrackInput{Status: TrackAccepted, StatusReason: strings.Repeat("a", MaxTrackReasonLen+1)}, "文字以内"},
		{"NUL 文字", open, TrackInput{Status: TrackOpen, Note: "a\x00b"}, "使えない文字"},
		{"不正な UTF-8", open, TrackInput{Status: TrackOpen, Note: "\xff"}, "使えない文字"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ValidateTrackInput(tt.cur, tt.in, today)
			if tt.wantErr == "" && got != "" {
				t.Fatalf("got %q, want no error", got)
			}
			if tt.wantErr != "" && !strings.Contains(got, tt.wantErr) {
				t.Fatalf("got %q, want %q", got, tt.wantErr)
			}
		})
	}
}

// trackOf は検出結果の管理情報を返す。
func trackOf(t *testing.T, s *Store, findingID int64) *Track {
	t.Helper()
	f, err := s.GetFinding(context.Background(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	return f.Track
}

func TestTrackCarriesOverAcrossScans(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	mk := func(run int64, rule, fp string, prio int) Finding {
		return Finding{ScanRunID: run, ProjectID: pr.ID, Tool: "semgrep", Category: "sast", RuleID: rule, Title: "x", Severity: "low", Priority: prio, Fingerprint: fp}
	}

	run1, _ := s.CreateScanRun(ctx, pr.ID, nil)
	if err := s.InsertFindings(ctx, []Finding{mk(run1, "a", "fp-a", 3)}); err != nil {
		t.Fatal(err)
	}
	tr := trackOf(t, s, 1)
	if tr == nil || tr.Status != TrackOpen {
		t.Fatalf("新しい検出は未対応: %+v", tr)
	}
	if _, _, err := s.UpdateTrack(ctx, tr.ID, TrackInput{Status: TrackInProgress, PriorityOverride: p(0), PriorityReason: "公開 API", Note: "来週直す", DueOn: "2026-12-01"}); err != nil {
		t.Fatal(err)
	}

	// 2回目のスキャン: 同じ識別子は引き継ぎ、新しい識別子は未対応。識別子の無い（#15 より前の形の）検出は管理情報なし
	run2, _ := s.CreateScanRun(ctx, pr.ID, nil)
	if err := s.InsertFindings(ctx, []Finding{mk(run2, "b", "fp-b", 1), mk(run2, "a", "fp-a", 3), mk(run2, "c", "", 2)}); err != nil {
		t.Fatal(err)
	}
	got, total, err := s.ListFindings(ctx, run2, FindingFilter{Limit: 10})
	if err != nil || total != 3 {
		t.Fatalf("total = %d, err = %v", total, err)
	}
	// 上書きした優先度（P0）で並ぶ
	if got[0].RuleID != "a" || got[0].EffectivePriority != 0 || got[0].Priority != 3 {
		t.Fatalf("先頭 = %+v", got[0])
	}
	a := got[0].Track
	if a == nil || a.ID != tr.ID || a.Status != TrackInProgress || a.Note != "来週直す" || a.DueOn != "2026-12-01" {
		t.Fatalf("引き継ぎ: %+v", a)
	}
	if got[1].RuleID != "b" || got[1].Track == nil || got[1].Track.Status != TrackOpen {
		t.Fatalf("新しい検出: %+v", got[1])
	}
	if got[2].RuleID != "c" || got[2].Track != nil || got[2].EffectivePriority != 2 {
		t.Fatalf("識別子なし: %+v", got[2])
	}

	// 絞り込みは上書き後の優先度とステータスで行う。識別子の無い検出は未対応として扱う
	if _, n, _ := s.ListFindings(ctx, run2, FindingFilter{Priorities: []int{0}, Limit: 10}); n != 1 {
		t.Fatalf("P0 = %d", n)
	}
	if _, n, _ := s.ListFindings(ctx, run2, FindingFilter{Priorities: []int{3}, Limit: 10}); n != 0 {
		t.Fatalf("P3 = %d", n)
	}
	if _, n, _ := s.ListFindings(ctx, run2, FindingFilter{Statuses: []string{TrackOpen}, Limit: 10}); n != 2 {
		t.Fatalf("open = %d", n)
	}
	if _, n, _ := s.ListFindings(ctx, run2, FindingFilter{Statuses: []string{TrackInProgress}, Limit: 10}); n != 1 {
		t.Fatalf("in_progress = %d", n)
	}
	r, _ := s.GetScanRun(ctx, run2)
	if r.Counts != (Counts{P0: 1, P1: 1, P2: 1, Total: 3}) {
		t.Fatalf("counts = %+v", r.Counts)
	}
	// 管理情報はプロジェクトごと。同じ識別子でも別のプロジェクトとは共有しない
	pr2, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "q"})
	run3, _ := s.CreateScanRun(ctx, pr2.ID, nil)
	other := mk(run3, "a", "fp-a", 4)
	other.ProjectID = pr2.ID
	if err := s.InsertFindings(ctx, []Finding{other}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.ListFindings(ctx, run3, FindingFilter{Limit: 10}); got[0].Track.Status != TrackOpen || got[0].Track.ID == tr.ID {
		t.Fatalf("別プロジェクト: %+v", got[0].Track)
	}
}

func TestUpdateTrackEvents(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	run, _ := s.CreateScanRun(ctx, pr.ID, nil)
	_ = s.InsertFindings(ctx, []Finding{{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "r", Title: "x", Severity: "low", Priority: 3, Fingerprint: "fp"}})
	id := trackOf(t, s, 1).ID

	// 検証エラーは保存せず、履歴も残さない
	_, _, err := s.UpdateTrack(ctx, id, TrackInput{Status: TrackAccepted})
	var ie *TrackInputError
	if !errors.As(err, &ie) {
		t.Fatalf("err = %v", err)
	}
	if ev, _ := s.ListFindingEvents(ctx, id, 10); len(ev) != 0 {
		t.Fatalf("events = %+v", ev)
	}

	tr, fields, err := s.UpdateTrack(ctx, id, TrackInput{Status: TrackAccepted, StatusReason: "社内限定", ExceptionExpiresOn: "2999-01-01", PriorityOverride: p(2), PriorityReason: "影響小"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(fields, ",") != "status,priority,exception_expires_on" {
		t.Fatalf("fields = %v", fields)
	}
	if tr.Status != TrackAccepted || tr.ExceptionExpiresOn != "2999-01-01" || *tr.PriorityOverride != 2 {
		t.Fatalf("track = %+v", tr)
	}

	// 変更が無ければ履歴を残さない
	if _, fields, err := s.UpdateTrack(ctx, id, TrackInput{Status: TrackAccepted, StatusReason: "社内限定", ExceptionExpiresOn: "2999-01-01", PriorityOverride: p(2), PriorityReason: "影響小"}); err != nil || len(fields) != 0 {
		t.Fatalf("no-op: fields = %v, err = %v", fields, err)
	}

	// 上書きをやめると理由も消える。例外をやめるときは有効期限も外す
	tr, fields, err = s.UpdateTrack(ctx, id, TrackInput{Status: TrackFixed, Note: "v2 で修正"})
	if err != nil {
		t.Fatal(err)
	}
	if tr.PriorityOverride != nil || tr.PriorityReason != "" || tr.ExceptionExpiresOn != "" || tr.StatusReason != "" {
		t.Fatalf("track = %+v", tr)
	}
	if strings.Join(fields, ",") != "status,priority,exception_expires_on,note" {
		t.Fatalf("fields = %v", fields)
	}

	ev, err := s.ListFindingEvents(ctx, id, 10)
	if err != nil || len(ev) != 7 {
		t.Fatalf("events = %d, err = %v", len(ev), err)
	}
	// 新しい順。最新はメモの変更
	if ev[0].Field != "note" || ev[0].NewValue != "v2 で修正" || ev[0].Actor != ActorUser {
		t.Fatalf("ev[0] = %+v", ev[0])
	}
	last := ev[len(ev)-1]
	if last.Field != "status" || last.OldValue != TrackOpen || last.NewValue != TrackAccepted || last.Reason != "社内限定" {
		t.Fatalf("最初の変更 = %+v", last)
	}

	if _, _, err := s.UpdateTrack(ctx, 999, TrackInput{Status: TrackOpen}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestExpireExceptions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	base := time.Date(2026, 11, 11, 12, 0, 0, 0, time.Local)
	s.now = func() time.Time { return base }
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	run, _ := s.CreateScanRun(ctx, pr.ID, nil)
	_ = s.InsertFindings(ctx, []Finding{
		{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "a", Title: "x", Severity: "low", Priority: 3, Fingerprint: "a"},
		{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "b", Title: "x", Severity: "low", Priority: 3, Fingerprint: "b"},
		{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "c", Title: "x", Severity: "low", Priority: 3, Fingerprint: "c"},
	})
	today := s.today()
	tomorrow := base.AddDate(0, 0, 1).Format(DateLayout)
	// a: 今日まで有効、b: 明日まで有効、c: 期限なし
	for id, exp := range map[int64]string{1: today, 2: tomorrow, 3: ""} {
		if _, _, err := s.UpdateTrack(ctx, trackOf(t, s, id).ID, TrackInput{Status: TrackAccepted, StatusReason: "r", ExceptionExpiresOn: exp}); err != nil {
			t.Fatal(err)
		}
	}
	// 当日はまだ有効
	if n, err := s.ExpireExceptions(ctx); err != nil || n != 0 {
		t.Fatalf("当日: n = %d, err = %v", n, err)
	}
	// 翌日: a だけが戻る
	s.now = func() time.Time { return base.AddDate(0, 0, 1) }
	if n, err := s.ExpireExceptions(ctx); err != nil || n != 1 {
		t.Fatalf("翌日: n = %d, err = %v", n, err)
	}
	a := trackOf(t, s, 1)
	if a.Status != TrackOpen || a.ExceptionExpiresOn != "" || a.StatusReason != "" {
		t.Fatalf("a = %+v", a)
	}
	if b := trackOf(t, s, 2); b.Status != TrackAccepted {
		t.Fatalf("b = %+v", b)
	}
	if c := trackOf(t, s, 3); c.Status != TrackAccepted {
		t.Fatalf("期限なしは戻らない: %+v", c)
	}
	ev, _ := s.ListFindingEvents(ctx, a.ID, 10)
	if ev[0].Actor != ActorSystem || ev[0].NewValue != TrackOpen || !strings.Contains(ev[0].Reason, today) {
		t.Fatalf("履歴 = %+v", ev[0])
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'finding.exception_expired' AND target_id = ?`, a.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit = %d, err = %v", n, err)
	}
	// 2回目は何もしない
	if n, _ := s.ExpireExceptions(ctx); n != 0 {
		t.Fatalf("2回目: n = %d", n)
	}
}

func TestMissingFindings(t *testing.T) {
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

	failedRun, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	finish(failedRun, StatusFailed, map[string]string{"semgrep": StatusFailed, "trivy": StatusFailed})
	if prev, _ := s.PreviousScanRun(ctx, failedRun); prev != 0 {
		t.Fatalf("前回なし: %d", prev)
	}

	run1, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	_ = s.InsertFindings(ctx, []Finding{
		mk(run1, "semgrep", "kept", "k"),
		mk(run1, "semgrep", "gone", "g"), mk(run1, "semgrep", "gone", "g"), // 同じ識別子が2件（別のアップロードの同じファイルなど）
		mk(run1, "trivy", "sca-gone", "s"),
		mk(run1, "semgrep", "old", ""), // 識別子なしは比べられない
	})
	finish(run1, StatusSucceeded, map[string]string{"semgrep": StatusSucceeded, "trivy": StatusSucceeded})

	// 2回目: trivy は失敗したので、trivy の検出は「消えた」に含めない
	run2, _ := s.CreateScanRun(ctx, pr.ID, tasks)
	_ = s.InsertFindings(ctx, []Finding{mk(run2, "semgrep", "kept", "k")})
	finish(run2, StatusPartial, map[string]string{"semgrep": StatusSucceeded, "trivy": StatusFailed})

	prev, err := s.PreviousScanRun(ctx, run2)
	if err != nil || prev != run1 {
		t.Fatalf("prev = %d, err = %v（失敗したスキャンは飛ばす）", prev, err)
	}
	got, total, err := s.MissingFindings(ctx, run2, prev, 0, 10)
	if err != nil || total != 1 || len(got) != 1 || got[0].RuleID != "gone" || got[0].Track == nil {
		t.Fatalf("missing = %+v, total = %d, err = %v", got, total, err)
	}
}

// TestAnalysisDoesNotChangeTrack は AI の解析結果を保存しても、ステータスや優先度が変わらないことを確かめる（要件 7.8.7）。
func TestAnalysisDoesNotChangeTrack(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	run, _ := s.CreateScanRun(ctx, pr.ID, nil)
	_ = s.InsertFindings(ctx, []Finding{{ScanRunID: run, ProjectID: pr.ID, Tool: "t", Category: "sast", RuleID: "r", Title: "x", Severity: "high", Priority: 1, Fingerprint: "fp"}})
	if err := s.EnsurePrompt(ctx, "finding-analysis", "system"); err != nil {
		t.Fatal(err)
	}
	prompt, err := s.LatestPrompt(ctx, "finding-analysis")
	if err != nil {
		t.Fatal(err)
	}
	before := trackOf(t, s, 1)
	aid, err := s.CreateAnalysis(ctx, 1, prompt.ID, "local")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartAnalysis(ctx, aid, prompt.ID, "m"); err != nil {
		t.Fatal(err)
	}
	// AI が「誤検出の可能性が高い」と答えても、ステータスは変わらない
	if err := s.FinishAnalysis(ctx, aid, AnalysisResult{Summary: "s", FPLikelihood: "high", FPReason: "テストコード"}); err != nil {
		t.Fatal(err)
	}
	after := trackOf(t, s, 1)
	if *before != *after {
		t.Fatalf("before = %+v, after = %+v", before, after)
	}
	f, _ := s.GetFinding(ctx, 1)
	if f.EffectivePriority != 1 {
		t.Fatalf("priority = %d", f.EffectivePriority)
	}
	if ev, _ := s.ListFindingEvents(ctx, after.ID, 10); len(ev) != 0 {
		t.Fatalf("events = %+v", ev)
	}
}

// PruneScanRuns は、新しい keep 件より古いスキャンを消す。待機中・実行中と except は消さない（Issue #115）。
// 検出結果は一緒に消え、管理情報（finding_tracks）は残る。
func TestPruneScanRuns(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pj, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "q"})
	if err != nil {
		t.Fatal(err)
	}
	newRun := func(projectID int64, status string) int64 {
		t.Helper()
		id, err := s.CreateScanRun(ctx, projectID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != StatusQueued {
			if err := s.FinishScanRun(ctx, id, status, ""); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	// 古い順に: 実行中、成功、失敗、成功、成功（新しい2件を残す）
	running := newRun(pj.ID, StatusQueued)
	if err := s.StartScanRun(ctx, running); err != nil {
		t.Fatal(err)
	}
	old1 := newRun(pj.ID, StatusSucceeded)
	except := newRun(pj.ID, StatusFailed)
	old2 := newRun(pj.ID, StatusSucceeded)
	keep1 := newRun(pj.ID, StatusSucceeded)
	keep2 := newRun(pj.ID, StatusSucceeded)
	otherRun := newRun(other.ID, StatusSucceeded)
	_ = old2

	tests := []struct {
		name   string
		keep   int
		except int64
		want   []int64
	}{
		{"keep が 0 は拒否", 0, 0, nil},
		{"古いものを古い順に消す。実行中と except は残す", 2, except, []int64{old1, old2}},
		{"もう消すものは無い", 2, except, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.PruneScanRuns(ctx, pj.ID, tt.keep, tt.except)
			if tt.keep < 1 {
				if err == nil {
					t.Fatal("keep = 0 を受け付けた")
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, err = %v, want %v", got, err, tt.want)
			}
		})
	}
	for _, id := range []int64{running, except, keep1, keep2, otherRun} {
		if _, err := s.GetScanRun(ctx, id); err != nil {
			t.Errorf("#%d が消えた: %v", id, err)
		}
	}
	for _, id := range []int64{old1, old2} {
		if _, err := s.GetScanRun(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("#%d が残っている: %v", id, err)
		}
	}
}
