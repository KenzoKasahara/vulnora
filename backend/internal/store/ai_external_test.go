package store

import (
	"context"
	"testing"
	"time"
)

// TestExternalUsageSince は、外部 AI の使用量を、日付の境目ちょうどで正しく数えるかを確かめる（Issue #7）。
// 時刻は RFC3339Nano の文字列で持っていて、秒の端数の有無で文字列の長さが変わるため、境目を試す。
func TestExternalUsageSince(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	p, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	// 送信ログは、実在する検出結果に対して作る（Issue #321）
	runID, err := s.CreateScanRun(ctx, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFindings(ctx, []Finding{{ScanRunID: runID, ProjectID: p.ID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1}}); err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE scan_run_id = ?`, runID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsurePrompt(ctx, "finding_analysis", "sys"); err != nil {
		t.Fatal(err)
	}
	prompt, err := s.LatestPrompt(ctx, "finding_analysis")
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 11, 13, 15, 0, 0, 0, time.UTC)
	rows := []struct {
		status string
		sentAt string
		tokens int
	}{
		{TransmissionSent, "2026-11-13T14:59:59.999999999Z", 1000}, // 前の日
		{TransmissionSent, "2026-11-13T14:59:59Z", 1000},           // 前の日
		{TransmissionSent, "2026-11-13T15:00:00Z", 1},              // 境目ちょうど
		{TransmissionSent, "2026-11-13T15:00:00.5Z", 2},
		{TransmissionSent, "2026-11-14T01:00:00Z", 4},
		{TransmissionConfirmed, "", 0},
		{TransmissionPreviewed, "", 0},
		{TransmissionFailed, "", 0},
	}
	for _, r := range rows {
		tr, err := s.CreateTransmission(ctx, NewTransmission{ProjectID: p.ID, FindingID: findingID, PromptID: prompt.ID, UserID: 1,
			Provider: "openai", Model: "m", Classification: ClassC1, SendLevel: LevelSnippet, ExpiresAt: since})
		if err != nil {
			t.Fatal(err)
		}
		var sent any
		if r.sentAt != "" {
			sent = r.sentAt
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE ai_transmissions SET status = ?, sent_at = ?, input_tokens = ?, output_tokens = ? WHERE id = ?`,
			r.status, sent, r.tokens, r.tokens*10, tr.ID); err != nil {
			t.Fatal(err)
		}
	}
	u, err := s.ExternalUsageSince(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	if want := (ExternalUsage{Requests: 3, Pending: 1, InputTokens: 7, OutputTokens: 70}); u != want {
		t.Fatalf("使用量 = %+v, want %+v", u, want)
	}
	// 境目がほかのタイムゾーンで渡されても、同じ時刻なら同じ結果になる。
	jst := time.FixedZone("JST", 9*60*60)
	if u2, err := s.ExternalUsageSince(ctx, since.In(jst)); err != nil || u2 != u {
		t.Fatalf("JST: %+v, %v", u2, err)
	}
}
