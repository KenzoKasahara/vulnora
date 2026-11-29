package ai

import (
	"context"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// blockingProvider は、呼ばれたら started を閉じ、ctx が終わるまで返らない（実行中の中止を試すため）。
type blockingProvider struct {
	name    string
	started chan struct{}
	calls   int
}

func newBlocking(name string) *blockingProvider {
	return &blockingProvider{name: name, started: make(chan struct{})}
}

func (p *blockingProvider) Name() string { return p.name }
func (p *blockingProvider) Complete(ctx context.Context, _ Request) (Response, error) {
	p.calls++
	close(p.started)
	<-ctx.Done()
	return Response{InputTokens: 10}, ctx.Err()
}
func (p *blockingProvider) Models(context.Context) ([]string, error) { return []string{"m"}, nil }

// blockingDecider は、判定用のモデルの blockingProvider。
type blockingDecider struct{ started chan struct{} }

func (d *blockingDecider) Decide(ctx context.Context, _ DecisionRequest) (DecisionResponse, error) {
	close(d.started)
	<-ctx.Done()
	return DecisionResponse{}, ctx.Err()
}

// runAsync は f を別の goroutine で動かし、終わったら閉じるチャネルを返す。
func runAsync(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	return done
}

func TestCancelLocalAnalysis(t *testing.T) {
	ctx := context.Background()

	t.Run("実行中の解析を中止すると、要求を打ち切り、結果も失敗も書かない", func(t *testing.T) {
		p := newBlocking(ProviderLocal)
		a, st, ws := newAnalyzer(t, p)
		writeSource(t, ws, "u1/app.py", externalCode())
		f := findByRule(t, seedFindings(t, st), "eval")
		if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "test-model", "", ""); err != nil {
			t.Fatal(err)
		}
		id, err := a.EnqueueFinding(ctx, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		done := runAsync(func() { a.execute(ctx, id) })
		<-p.started
		n, err := a.CancelFinding(ctx, f.ID)
		if err != nil || n != 1 {
			t.Fatalf("CancelFinding = %d, %v", n, err)
		}
		<-done
		an, err := st.GetAnalysis(ctx, id)
		if err != nil || an.Status != store.StatusCanceled || an.Summary != "" || an.Error != "" || an.FinishedAt == nil {
			t.Fatalf("解析: %+v, %v", an, err)
		}
		// 中止したあとは、もう一度解析を受け付ける。
		if _, err := a.EnqueueFinding(ctx, f.ID); err != nil {
			t.Fatalf("中止のあとの受付: %v", err)
		}
	})

	t.Run("待機中の解析を中止すると、ワーカーは始めない", func(t *testing.T) {
		p := &fakeProvider{text: validOutput(`[]`)}
		a, st, _ := newAnalyzer(t, p)
		f := findByRule(t, seedFindings(t, st), "eval")
		if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "test-model", "", ""); err != nil {
			t.Fatal(err)
		}
		id, err := a.EnqueueFinding(ctx, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := a.CancelFinding(ctx, f.ID); err != nil || n != 1 {
			t.Fatalf("CancelFinding = %d, %v", n, err)
		}
		// 中止の前に ID を読んでいたワーカーが、あとから始めようとしても始めない。
		a.execute(ctx, id)
		if len(p.reqs) != 0 {
			t.Fatal("中止したのに AI を呼んだ")
		}
		an, err := st.GetAnalysis(ctx, id)
		if err != nil || an.Status != store.StatusCanceled || an.StartedAt != nil {
			t.Fatalf("解析: %+v, %v", an, err)
		}
		// 終わったものは中止の対象にしない。
		if n, err := a.CancelFinding(ctx, f.ID); err != nil || n != 0 {
			t.Fatalf("2回目の中止 = %d, %v", n, err)
		}
	})

	t.Run("スキャン単位でまとめて中止する", func(t *testing.T) {
		a, st, _ := newAnalyzer(t, &fakeProvider{})
		fs := seedFindings(t, st)
		if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "test-model", "", ""); err != nil {
			t.Fatal(err)
		}
		// 別のスキャンの解析は中止しない。
		other := seedFindings(t, st)
		if _, err := a.EnqueueFinding(ctx, other[0].ID); err != nil {
			t.Fatal(err)
		}
		queued, err := a.EnqueueRun(ctx, fs[0].ScanRunID, 3)
		if err != nil || queued != 3 {
			t.Fatalf("EnqueueRun = %d, %v", queued, err)
		}
		n, err := a.CancelRun(ctx, fs[0].ScanRunID)
		if err != nil || n != 3 {
			t.Fatalf("CancelRun = %d, %v", n, err)
		}
		c, err := st.CountRunAnalyses(ctx, fs[0].ScanRunID)
		if err != nil || c.Canceled != 3 || c.Queued != 0 {
			t.Fatalf("件数: %+v, %v", c, err)
		}
		c, err = st.CountRunAnalyses(ctx, other[0].ScanRunID)
		if err != nil || c.Queued != 1 || c.Canceled != 0 {
			t.Fatalf("別のスキャンの件数: %+v, %v", c, err)
		}
	})
}

func TestCancelExternalAnalysis(t *testing.T) {
	ctx := context.Background()

	t.Run("送る前に中止すると、送らず、送信ログは送る前に止めた扱いにする", func(t *testing.T) {
		a, st, p, f := newExternal(t, "C1", "snippet")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, testAPIKey)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := a.CancelFinding(ctx, f.ID); err != nil || n != 1 {
			t.Fatalf("CancelFinding = %d, %v", n, err)
		}
		// 入力した API キーはメモリから捨てる。
		if k := a.takeOneTimeKey(pv.Transmission.ID); k != "" {
			t.Fatal("API キーが残っている")
		}
		a.execute(ctx, aid)
		if len(p.calls()) != 0 {
			t.Fatal("中止したのに送った")
		}
		tr, err := st.GetTransmission(ctx, pv.Transmission.ID)
		if err != nil || tr.Status != store.TransmissionFailed || tr.SentAt != nil || tr.Error != "送る前に中止しました" {
			t.Fatalf("送信ログ: %+v, %v", tr, err)
		}
		an, err := st.GetAnalysis(ctx, aid)
		if err != nil || an.Status != store.StatusCanceled {
			t.Fatalf("解析: %+v, %v", an, err)
		}
		// 送信待ちとして数えない（1日の回数の上限。Issue #7）。
		u, err := st.ExternalUsageSince(ctx, tr.CreatedAt.Add(-1))
		if err != nil || u.Pending != 0 || u.Requests != 0 {
			t.Fatalf("使用量: %+v, %v", u, err)
		}
	})

	t.Run("送ったあとに中止すると、応答を待たずに打ち切り、送信ログは送った扱いのまま残す", func(t *testing.T) {
		a, st, _, f := newExternal(t, "C1", "snippet")
		bp := newBlocking("openai")
		useExternal(t, a, bp, "test-model")
		pv, err := a.PreviewExternal(ctx, f.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		done := runAsync(func() { a.execute(ctx, aid) })
		<-bp.started
		if n, err := a.CancelFinding(ctx, f.ID); err != nil || n != 1 {
			t.Fatalf("CancelFinding = %d, %v", n, err)
		}
		<-done
		tr, err := st.GetTransmission(ctx, pv.Transmission.ID)
		if err != nil || tr.Status != store.TransmissionSent || tr.SentAt == nil || tr.Error != errCanceledAfterSend {
			t.Fatalf("送信ログ: %+v, %v", tr, err)
		}
		an, err := st.GetAnalysis(ctx, aid)
		if err != nil || an.Status != store.StatusCanceled || an.Summary != "" {
			t.Fatalf("解析: %+v, %v", an, err)
		}
		// 送った回数には数える。
		u, err := st.ExternalUsageSince(ctx, tr.CreatedAt.Add(-1))
		if err != nil || u.Requests != 1 {
			t.Fatalf("使用量: %+v, %v", u, err)
		}
	})
}

func TestCancelJudgement(t *testing.T) {
	ctx := context.Background()

	t.Run("実行中の判定を中止すると、要求を打ち切り、結果を書かない", func(t *testing.T) {
		d := &blockingDecider{started: make(chan struct{})}
		a, st, fs := newJudge(t, d)
		saveDiagram(t, st, false)
		f := findByRule(t, fs, "x")
		id, err := a.EnqueueJudgement(ctx, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		done := runAsync(func() { a.executeJudgement(ctx, id) })
		<-d.started
		if n, err := a.CancelFindingJudgements(ctx, f.ID); err != nil || n != 1 {
			t.Fatalf("CancelFindingJudgements = %d, %v", n, err)
		}
		<-done
		j, err := st.GetJudgement(ctx, id)
		if err != nil || j.Status != store.StatusCanceled || j.Priority != nil || j.Error != "" {
			t.Fatalf("判定: %+v, %v", j, err)
		}
	})

	t.Run("待機中の判定をスキャン単位でまとめて中止する", func(t *testing.T) {
		d := &fakeDecider{}
		a, st, fs := newJudge(t, d)
		saveDiagram(t, st, false)
		queued, err := a.EnqueueRunJudgements(ctx, fs[0].ScanRunID, 3)
		if err != nil || queued != 3 {
			t.Fatalf("EnqueueRunJudgements = %d, %v", queued, err)
		}
		n, err := a.CancelRunJudgements(ctx, fs[0].ScanRunID)
		if err != nil || n != 3 {
			t.Fatalf("CancelRunJudgements = %d, %v", n, err)
		}
		if id, err := st.NextQueuedJudgement(ctx); err != nil || id != 0 {
			t.Fatalf("待機中が残っている: %d, %v", id, err)
		}
		c, err := st.CountRunJudgements(ctx, fs[0].ScanRunID)
		if err != nil || c.Canceled != 3 {
			t.Fatalf("件数: %+v, %v", c, err)
		}
		if len(d.reqs) != 0 {
			t.Fatal("中止したのに判定した")
		}
	})
}
