package ai

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
)

func rawDB(t *testing.T, a *Analyzer) *sql.DB {
	t.Helper()
	return storetest.RawDB(t, a.Store)
}

// externalFake はテスト用の外部 AI。通信はしない。
type externalFake struct {
	fakeProvider
	name string
}

func (p *externalFake) Name() string { return p.name }

func (p *externalFake) calls() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.reqs...)
}

// externalCode は検出結果のファイル。3行目が SAST、5行目が Secrets の検出行。60行目は前後30行の外。
func externalCode() string {
	var b strings.Builder
	b.WriteString("import os\n\nresult = eval(user_input)\n\napi_key = '" + fakeSecretLn + "'\npassword = '" + fakePassword + "'\n")
	for i := 7; i < 60; i++ {
		b.WriteString("pass\n")
	}
	b.WriteString("FAR_AWAY_LINE = 1\n")
	return b.String()
}

// fakeSecrets は API キーの保存先の偽物。
type fakeSecrets map[string]string

func (s fakeSecrets) Get(ref string) (string, error) {
	v, ok := s[ref]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

// testAPIKey はテスト用の API キー（ランダムな無効の値）。
const testAPIKey = "sk-test-7f3a9c1e5b2d8046aa" //nolint:gosec // G101: テスト用に作った、どこでも使えない値

// useExternal は、外部 AI を OpenAI のモデル model にし、API キーを保存した状態で、プロバイダを p にする。
// 作るときに渡された API キーは keys に残す。
func useExternal(t *testing.T, a *Analyzer, p Provider, model string) *[]string {
	t.Helper()
	if err := a.SetExternalConfig(context.Background(), ProviderOpenAI, model); err != nil {
		t.Fatal(err)
	}
	a.Secrets = fakeSecrets{APIKeyRef(ProviderOpenAI): testAPIKey}
	keys := &[]string{}
	a.NewExternal = func(name, key string) Provider {
		*keys = append(*keys, key)
		return p
	}
	return keys
}

// newExternal は、外部送信を有効にし、プロジェクト1を class と level にした Analyzer を返す。
func newExternal(t *testing.T, class, level string) (*Analyzer, *store.Store, *externalFake, store.Finding) {
	t.Helper()
	ctx := context.Background()
	p := &externalFake{fakeProvider: fakeProvider{text: validOutput(`[{"filePath":"u1/app.py","line":3,"note":"eval"}]`)}, name: "openai"}
	a, st, ws := newAnalyzer(t, &fakeProvider{})
	useExternal(t, a, p, "test-model")
	writeSource(t, ws, "u1/app.py", externalCode())
	f := findByRule(t, seedFindings(t, st), "eval")
	if err := a.SetExternalEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.UpdateProjectAIPolicy(ctx, 1, class, level); err != nil {
		t.Fatal(err)
	}
	finishScans(t, st)
	return a, st, p, f
}

// finishScans はスキャンを終わった状態にする（実行中は送れないため）。
func finishScans(t *testing.T, st *store.Store) {
	t.Helper()
	runs, _, err := st.ListScanRuns(context.Background(), 1, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		if err := st.FinishScanRun(context.Background(), r.ID, "succeeded", ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestValidateAIPolicy(t *testing.T) {
	tests := []struct {
		class, level string
		ok           bool
	}{
		{"C3", "none", true},
		{"C3", "metadata", false}, // C3 は none から変えられない
		{"C2", "snippet", true},
		{"C2", "full", false},
		{"C1", "snippet", true},
		{"C1", "full", false},
		{"C0", "full", true},
		{"C4", "none", false},
		{"C0", "all", false},
		{"", "", false},
	}
	for _, tt := range tests {
		if msg := store.ValidateAIPolicy(tt.class, tt.level); (msg == "") != tt.ok {
			t.Errorf("ValidateAIPolicy(%q, %q) = %q, ok want %v", tt.class, tt.level, msg, tt.ok)
		}
	}
}

func TestLevelAllowed(t *testing.T) {
	tests := []struct {
		class, current, level string
		want                  bool
	}{
		{"C0", "full", "full", true},
		{"C0", "snippet", "full", false}, // プロジェクトの送信レベルを超える
		{"C0", "full", "metadata", true},
		{"C1", "full", "full", false}, // DB が書き換えられていても、区分の上限を超えない
		{"C3", "full", "metadata", false},
		{"C0", "full", "none", false}, // none は送らない
		{"C0", "full", "unknown", false},
		{"C0", "unknown", "metadata", false},
	}
	for _, tt := range tests {
		if got := store.LevelAllowed(tt.class, tt.current, tt.level); got != tt.want {
			t.Errorf("LevelAllowed(%q, %q, %q) = %v, want %v", tt.class, tt.current, tt.level, got, tt.want)
		}
	}
}

func TestPreviewExternalRefuses(t *testing.T) {
	ctx := context.Background()
	t.Run("既定（C3、none）では送れない", func(t *testing.T) {
		a, st, ws := newAnalyzer(t, &fakeProvider{})
		useExternal(t, a, &externalFake{name: "openai"}, "m")
		writeSource(t, ws, "u1/app.py", externalCode())
		f := findByRule(t, seedFindings(t, st), "eval")
		finishScans(t, st)
		p, err := st.GetProject(ctx, 1)
		if err != nil || p.Classification != store.ClassC3 || p.SendLevel != store.LevelNone {
			t.Fatalf("既定: %+v, %v", p, err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrExternalDisabled) {
			t.Fatalf("無効のまま: err = %v", err)
		}
		if err := a.SetExternalEnabled(ctx, true); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrSendLevelNone) {
			t.Fatalf("C3: err = %v", err)
		}
	})
	t.Run("プロバイダが未設定なら送れない", func(t *testing.T) {
		a, st, _, f := newExternal(t, "C0", "full")
		if err := st.SetSettings(ctx, map[string]string{settingExternalProvider: ""}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrExternalNotConfigured) {
			t.Fatalf("err = %v", err)
		}
		// ローカル LLM は外部として使わない（DB が書き換えられていても）。
		if err := st.SetSettings(ctx, map[string]string{settingExternalProvider: ProviderLocal}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrExternalNotConfigured) {
			t.Fatalf("local: err = %v", err)
		}
		if err := a.SetExternalConfig(ctx, ProviderLocal, "m"); err == nil {
			t.Fatal("local を外部のプロバイダとして保存した")
		}
	})
	t.Run("スキャンの実行中は送れない", func(t *testing.T) {
		a, st, _, f := newExternal(t, "C0", "full")
		if _, err := st.CreateScanRun(ctx, 1, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrScanActive) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("DB の送信レベルが区分の上限を超えていても送れない", func(t *testing.T) {
		a, _, _, f := newExternal(t, "C3", "none")
		db := rawDB(t, a)
		if _, err := db.ExecContext(ctx, `UPDATE projects SET send_level = 'full' WHERE id = 1`); err != nil {
			t.Fatal(err)
		}
		if _, err := a.PreviewExternal(ctx, f.ID, 1); !errors.Is(err, ErrSendLevelNone) {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestPreviewExternalLevels は、送信レベルごとに、送る内容がその範囲に収まっていることを確かめる。
func TestPreviewExternalLevels(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		class, level string
		want         []string // 送る内容に入っているべき文字列
		gone         []string // 入っていてはいけない文字列
	}{
		{"C2", "metadata", []string{`"ruleId": "eval"`}, []string{"eval(user_input)", fakeSecretLn, fakePassword, "FAR_AWAY_LINE"}},
		{"C1", "snippet", []string{"eval(user_input)", MaskedLine}, []string{fakeSecretLn, fakePassword, "FAR_AWAY_LINE"}},
		{"C0", "full", []string{"eval(user_input)", "FAR_AWAY_LINE", MaskedLine}, []string{fakeSecretLn, fakePassword}},
	}
	for _, tt := range tests {
		t.Run(tt.level, func(t *testing.T) {
			a, st, p, f := newExternal(t, tt.class, tt.level)
			pv, err := a.PreviewExternal(ctx, f.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tt.want {
				if !strings.Contains(pv.User, s) {
					t.Errorf("%q が無い", s)
				}
			}
			for _, s := range tt.gone {
				if strings.Contains(pv.User, s) {
					t.Errorf("%q が入っている", s)
				}
			}
			tr := pv.Transmission
			if tr.Status != store.TransmissionPreviewed || tr.SendLevel != tt.level || tr.Classification != tt.class || tr.Provider != "openai" || tr.Model != "test-model" {
				t.Fatalf("送信ログ: %+v", tr)
			}
			// 保存した内容は、見せた内容と同じ。
			b, err := a.WS.ReadTransmission(1, tr.ID)
			if err != nil || !strings.Contains(string(b), "eval") || int64(len(b)) != tr.PayloadBytes {
				t.Fatalf("保存した内容: %d bytes, err = %v", len(b), err)
			}
			// プレビューだけでは送らない。
			a.Run(cancelledCtx())
			if n := len(p.calls()); n != 0 {
				t.Fatalf("確認の前に %d 回送った", n)
			}
			if _, err := st.GetTransmission(ctx, tr.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func cancelledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestConfirmAndSendExternal(t *testing.T) {
	ctx := context.Background()

	t.Run("確認すると、保存した内容をそのまま送る", func(t *testing.T) {
		a, st, p, f := newExternal(t, "C1", "snippet")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); !errors.Is(err, store.ErrTransmissionState) {
			t.Fatalf("2回目の確認: err = %v", err)
		}
		a.execute(ctx, aid)
		calls := p.calls()
		if len(calls) != 1 || calls[0].User != pv.User || calls[0].System != pv.System || calls[0].Model != "test-model" {
			t.Fatalf("送った内容がプレビューと違う: %d 回", len(calls))
		}
		an, err := st.GetAnalysis(ctx, aid)
		if err != nil || an.Status != store.StatusSucceeded || an.Provider != "openai" || len(an.Evidence) != 1 {
			t.Fatalf("解析: %+v, %v", an, err)
		}
		tr, err := st.GetTransmission(ctx, pv.Transmission.ID)
		if err != nil || tr.Status != store.TransmissionSent || tr.SentAt == nil || tr.InputTokens != 100 || tr.AnalysisID == nil || *tr.AnalysisID != aid {
			t.Fatalf("送信ログ: %+v, %v", tr, err)
		}
		var n int
		if err := rawDB(t, a).QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'ai.external.send' AND user_id = 1 AND detail NOT LIKE '%eval%'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("監査ログ: %d, %v", n, err)
		}
	})

	t.Run("ほかの利用者は確認できない", func(t *testing.T) {
		a, _, _, f := newExternal(t, "C0", "full")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 2, ""); !errors.Is(err, ErrNotPreviewOwner) {
			t.Fatalf("err = %v", err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID+100, pv.Transmission.ID, 1, ""); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("別の検出結果: err = %v", err)
		}
	})

	t.Run("期限を過ぎたプレビューは確認できない", func(t *testing.T) {
		a, _, p, f := newExternal(t, "C0", "full")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB(t, a).ExecContext(ctx, `UPDATE ai_transmissions SET expires_at = ? WHERE id = ?`,
			time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), pv.Transmission.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); !errors.Is(err, store.ErrTransmissionState) {
			t.Fatalf("err = %v", err)
		}
		if len(p.calls()) != 0 {
			t.Fatal("送った")
		}
	})

	// プレビューのあとで設定が変わったら、確認でも、送る直前でも止める。
	changes := []struct {
		name   string
		change func(t *testing.T, a *Analyzer, st *store.Store)
	}{
		{"外部送信を無効にした", func(t *testing.T, a *Analyzer, _ *store.Store) {
			if err := a.SetExternalEnabled(context.Background(), false); err != nil {
				t.Fatal(err)
			}
		}},
		{"送信レベルを下げた", func(t *testing.T, _ *Analyzer, st *store.Store) {
			if _, _, err := st.UpdateProjectAIPolicy(context.Background(), 1, "C0", "metadata"); err != nil {
				t.Fatal(err)
			}
		}},
		{"機密区分を C3 にした", func(t *testing.T, _ *Analyzer, st *store.Store) {
			if _, _, err := st.UpdateProjectAIPolicy(context.Background(), 1, "C3", "none"); err != nil {
				t.Fatal(err)
			}
		}},
		{"モデルを変えた", func(t *testing.T, a *Analyzer, _ *store.Store) {
			if err := a.SetExternalConfig(context.Background(), ProviderOpenAI, "other-model"); err != nil {
				t.Fatal(err)
			}
		}},
		{"送る内容のファイルが書き換えられた", func(t *testing.T, a *Analyzer, st *store.Store) {
			list, _, err := st.ListTransmissions(context.Background(), 1, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(a.WS.TransmissionPath(1, list[0].ID), []byte(`{"system":"x","user":"leak"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range changes {
		t.Run("確認の前に"+c.name, func(t *testing.T) {
			a, st, p, f := newExternal(t, "C0", "full")
			pv, err := a.PreviewExternal(ctx, f.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
			c.change(t, a, st)
			if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); err == nil {
				t.Fatal("確認できた")
			}
			if tr, _ := st.GetTransmission(ctx, pv.Transmission.ID); tr.Status != store.TransmissionFailed {
				t.Fatalf("送信ログ: %s", tr.Status)
			}
			if len(p.calls()) != 0 {
				t.Fatal("送った")
			}
		})
		t.Run("送る直前に"+c.name, func(t *testing.T) {
			a, st, p, f := newExternal(t, "C0", "full")
			pv, err := a.PreviewExternal(ctx, f.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
			aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
			if err != nil {
				t.Fatal(err)
			}
			c.change(t, a, st)
			a.execute(ctx, aid)
			if len(p.calls()) != 0 {
				t.Fatal("送った")
			}
			an, _ := st.GetAnalysis(ctx, aid)
			tr, _ := st.GetTransmission(ctx, pv.Transmission.ID)
			if an.Status != store.StatusFailed || tr.Status != store.TransmissionFailed || tr.SentAt != nil {
				t.Fatalf("解析 %s、送信ログ %s", an.Status, tr.Status)
			}
		})
	}

	t.Run("スキャンの実行中は確認を断り、プレビューは残す", func(t *testing.T) {
		a, st, p, f := newExternal(t, "C0", "full")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.CreateScanRun(ctx, 1, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); !errors.Is(err, ErrScanActive) {
			t.Fatalf("err = %v", err)
		}
		finishScans(t, st)
		if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); err != nil {
			t.Fatalf("スキャンのあと: %v", err)
		}
		if len(p.calls()) != 0 {
			t.Fatal("確認しただけで送った")
		}
	})
}
