package ai

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func TestValidateExternalLimits(t *testing.T) {
	tests := []struct {
		tokens, requests int
		ok               bool
	}{
		{4000, 20, true},
		{2000, 1, true},      // 下限ちょうど
		{100000, 1000, true}, // 上限ちょうど
		{1999, 20, false},
		{100001, 20, false},
		{4000, 0, false},
		{4000, 1001, false},
		{-1, -1, false},
	}
	for _, tt := range tests {
		if msg := ValidateExternalLimits(tt.tokens, tt.requests); (msg == "") != tt.ok {
			t.Errorf("ValidateExternalLimits(%d, %d) = %q, ok want %v", tt.tokens, tt.requests, msg, tt.ok)
		}
	}
}

func TestExternalLimitsSettings(t *testing.T) {
	ctx := context.Background()
	a, st, _ := newAnalyzer(t, &fakeProvider{})

	l, err := a.ExternalLimits(ctx)
	if err != nil || l.MaxTokensPerRequest != 4000 || l.MaxRequestsPerDay != 20 || l.Today != (store.ExternalUsage{}) {
		t.Fatalf("既定値: %+v, %v", l, err)
	}
	if err := a.SetExternalLimits(ctx, 8000, 5); err != nil {
		t.Fatal(err)
	}
	if l, _ := a.ExternalLimits(ctx); l.MaxTokensPerRequest != 8000 || l.MaxRequestsPerDay != 5 {
		t.Fatalf("保存した値: %+v", l)
	}
	if err := a.SetExternalLimits(ctx, 10, 5); err == nil {
		t.Fatal("範囲外を保存した")
	}
	// DB の値が壊れていたら、既定値（厳しい側）を使う。
	if err := st.SetSettings(ctx, map[string]string{settingMaxTokensPerRequest: "999999999", settingMaxRequestsPerDay: "x"}); err != nil {
		t.Fatal(err)
	}
	if l, _ := a.ExternalLimits(ctx); l.MaxTokensPerRequest != 4000 || l.MaxRequestsPerDay != 20 {
		t.Fatalf("壊れた値: %+v", l)
	}
}

// sendOnce は、プレビュー、確認、送信を1回行う。
func sendOnce(t *testing.T, a *Analyzer, f store.Finding) store.Transmission {
	t.Helper()
	ctx := context.Background()
	pv, err := a.PreviewExternal(ctx, f.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	a.execute(ctx, aid)
	tr, err := a.Store.GetTransmission(ctx, pv.Transmission.ID)
	if err != nil || tr.Status != store.TransmissionSent {
		t.Fatalf("送信ログ: %+v, %v", tr, err)
	}
	return tr
}

func TestExternalRequestLimit(t *testing.T) {
	ctx := context.Background()

	t.Run("上限ちょうどまで送れて、超える分はプレビューも作らない", func(t *testing.T) {
		a, _, p, f := newExternal(t, "C1", "snippet")
		if err := a.SetExternalLimits(ctx, 4000, 2); err != nil {
			t.Fatal(err)
		}
		sendOnce(t, a, f)
		sendOnce(t, a, f)
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrRequestLimit) {
			t.Fatalf("3回目: err = %v", err)
		}
		if n := len(p.calls()); n != 2 {
			t.Fatalf("送った回数: %d", n)
		}
		l, err := a.ExternalLimits(ctx)
		if err != nil || l.Today.Requests != 2 || l.Today.InputTokens != 200 || l.Today.OutputTokens != 100 {
			t.Fatalf("使用量: %+v, %v", l.Today, err)
		}
	})

	t.Run("送信待ちも数える", func(t *testing.T) {
		a, _, _, f := newExternal(t, "C1", "snippet")
		if err := a.SetExternalLimits(ctx, 4000, 1); err != nil {
			t.Fatal(err)
		}
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		pv2, err := a.PreviewExternal(ctx, f.ID, 1) // まだ確認していないので作れる
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrRequestLimit) {
			t.Fatalf("プレビュー: err = %v", err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv2.Transmission.ID, 1, ""); !errors.Is(err, ErrRequestLimit) {
			t.Fatalf("確認: err = %v", err)
		}
		// 上限で断った確認は、上限を上げればやり直せる（プレビューは残す）。
		if tr, _ := a.Store.GetTransmission(ctx, pv2.Transmission.ID); tr.Status != store.TransmissionPreviewed {
			t.Fatalf("プレビューの状態: %s", tr.Status)
		}
	})

	t.Run("送る直前に上限に達していたら送らない", func(t *testing.T) {
		a, st, p, f := newExternal(t, "C1", "snippet")
		if err := a.SetExternalLimits(ctx, 4000, 2); err != nil {
			t.Fatal(err)
		}
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		// 確認のあとで、ほかの送信が1回あり、上限が1回に下がった。
		other, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB(t, a).ExecContext(ctx, `UPDATE ai_transmissions SET status = 'sent', sent_at = ? WHERE id = ?`,
			time.Now().UTC().Format(time.RFC3339Nano), other.Transmission.ID); err != nil {
			t.Fatal(err)
		}
		if err := a.SetExternalLimits(ctx, 4000, 1); err != nil {
			t.Fatal(err)
		}
		a.execute(ctx, aid)
		if len(p.calls()) != 0 {
			t.Fatal("上限を超えて送った")
		}
		tr, _ := st.GetTransmission(ctx, pv.Transmission.ID)
		an, _ := st.GetAnalysis(ctx, aid)
		if tr.Status != store.TransmissionFailed || tr.Error != ErrRequestLimit.Error() || an.Status != store.StatusFailed {
			t.Fatalf("送信ログ: %s %q, 解析: %s", tr.Status, tr.Error, an.Status)
		}
	})

	t.Run("日付が変わると数え直す", func(t *testing.T) {
		a, _, _, f := newExternal(t, "C1", "snippet")
		if err := a.SetExternalLimits(ctx, 4000, 1); err != nil {
			t.Fatal(err)
		}
		sendOnce(t, a, f)
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrRequestLimit) {
			t.Fatalf("同じ日: err = %v", err)
		}
		a.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
		if _, err := a.PreviewExternal(ctx, f.ID, 1); err != nil {
			t.Fatalf("次の日: err = %v", err)
		}
	})
}

func TestExternalTokenLimit(t *testing.T) {
	ctx := context.Background()

	t.Run("出力の上限を、1回あたりの上限の残りに絞る", func(t *testing.T) {
		a, _, p, f := newExternal(t, "C0", "full")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		est := pv.Transmission.EstimatedTokens
		if est+minExternalOutputTokens < minTokensPerRequest {
			t.Fatalf("見積もり %d が小さすぎて、境界を試せない", est)
		}
		// 上限ちょうど（入力の見積もり + 出力の最低限）なら送れて、出力の上限はその残りになる。
		if err := a.SetExternalLimits(ctx, est+minExternalOutputTokens, 20); err != nil {
			t.Fatal(err)
		}
		tr := sendOnce(t, a, f)
		if tr.EstimatedTokens != est {
			t.Fatalf("見積もりが変わった: %d -> %d", est, tr.EstimatedTokens)
		}
		calls := p.calls()
		if len(calls) != 1 || calls[0].MaxTokens != minExternalOutputTokens {
			t.Fatalf("MaxTokens = %d", calls[0].MaxTokens)
		}
		// 1 トークンでも足りなければ、プレビューも作らない。
		if err := a.SetExternalLimits(ctx, est+minExternalOutputTokens-1, 20); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrTokenLimit) {
			t.Fatalf("超過: err = %v", err)
		}
		// 上限が大きいときは、出力の上限は固定の上限（maxOutputTokens）のまま。
		if err := a.SetExternalLimits(ctx, maxTokensPerRequest, 20); err != nil {
			t.Fatal(err)
		}
		sendOnce(t, a, f)
		if calls := p.calls(); calls[1].MaxTokens != maxOutputTokens {
			t.Fatalf("MaxTokens = %d", calls[1].MaxTokens)
		}
	})

	t.Run("確認のあとで上限が下がったら送らない", func(t *testing.T) {
		a, st, p, f := newExternal(t, "C0", "full")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.SetExternalLimits(ctx, pv.Transmission.EstimatedTokens+minExternalOutputTokens-1, 20); err != nil {
			t.Fatal(err)
		}
		a.execute(ctx, aid)
		if len(p.calls()) != 0 {
			t.Fatal("上限を超えて送った")
		}
		if tr, _ := st.GetTransmission(ctx, pv.Transmission.ID); tr.Status != store.TransmissionFailed || tr.Error != ErrTokenLimit.Error() {
			t.Fatalf("送信ログ: %s %q", tr.Status, tr.Error)
		}
	})
}

func TestLocalAnalysisHasNoExternalLimit(t *testing.T) {
	// ローカル LLM には上限をかけない（2026-10-17 に利用者と合意）。外部の回数を使い切っていても解析できる。
	ctx := context.Background()
	a, _, _, f := newExternal(t, "C1", "snippet")
	local := &fakeProvider{text: validOutput(`[]`)}
	a.NewProvider = func(string) Provider { return local }
	if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "m", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.SetExternalLimits(ctx, 4000, 1); err != nil {
		t.Fatal(err)
	}
	sendOnce(t, a, f)
	aid, err := a.EnqueueFinding(ctx, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.execute(ctx, aid)
	local.mu.Lock()
	n := len(local.reqs)
	local.mu.Unlock()
	if n != 1 {
		t.Fatal("ローカル LLM の解析が上限で止まった")
	}
}
