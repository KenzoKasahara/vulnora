package ai

import (
	"context"
	"slices"
)

// 解析と判定の中止（Issue #140）。
//
// 待機中のものは DB の状態を canceled にするだけで、ワーカーは始めない（store.StartAnalysis が ErrNotQueued を返す）。
// 実行中のものは、DB の状態を canceled にしてから、ワーカーが LLM に送っている要求を打ち切る。
// ワーカーは、中止したものに結果も失敗も書かない（store の更新が状態を条件にしている）。

// ワーカーが実行する仕事の種類。
const (
	jobAnalysis  = "analysis"
	jobJudgement = "judgement"
)

// runningJob は、ワーカーが実行中の1件。ワーカーの同時実行数は1なので、1つだけ持つ。
type runningJob struct {
	kind   string
	id     int64
	cancel context.CancelFunc
}

// begin は、ワーカーが kind の id を始めるときに呼ぶ。返す ctx は、中止されると終わる。
// LLM への要求にはこの ctx を使い、DB の更新には元の ctx を使う（中止のあとも、送信ログの記録などを書けるように）。
func (a *Analyzer) begin(ctx context.Context, kind string, id int64) (context.Context, func()) {
	jctx, cancel := context.WithCancel(ctx)
	a.jobMu.Lock()
	a.job = runningJob{kind: kind, id: id, cancel: cancel}
	a.jobMu.Unlock()
	return jctx, func() {
		a.jobMu.Lock()
		if a.job.kind == kind && a.job.id == id {
			a.job = runningJob{}
		}
		a.jobMu.Unlock()
		cancel()
	}
}

// abort は、ワーカーが実行中のものが kind の ids に含まれていれば打ち切る。
func (a *Analyzer) abort(kind string, ids []int64) {
	a.jobMu.Lock()
	defer a.jobMu.Unlock()
	if a.job.cancel != nil && a.job.kind == kind && slices.Contains(ids, a.job.id) {
		a.job.cancel()
	}
}

// CancelFinding は、検出結果の待機中・実行中の解析を中止し、中止した件数を返す。
func (a *Analyzer) CancelFinding(ctx context.Context, findingID int64) (int, error) {
	ids, err := a.Store.CancelFindingAnalyses(ctx, findingID)
	if err != nil {
		return 0, err
	}
	a.afterCancelAnalyses(ctx, ids)
	return len(ids), nil
}

// CancelRun は、スキャンの検出結果の待機中・実行中の解析をまとめて中止し、中止した件数を返す。
func (a *Analyzer) CancelRun(ctx context.Context, runID int64) (int, error) {
	ids, err := a.Store.CancelRunAnalyses(ctx, runID)
	if err != nil {
		return 0, err
	}
	a.afterCancelAnalyses(ctx, ids)
	return len(ids), nil
}

// afterCancelAnalyses は、実行中のものを打ち切り、外部 AI へ送るために入力した API キーをメモリから捨てる。
func (a *Analyzer) afterCancelAnalyses(ctx context.Context, ids []int64) {
	a.abort(jobAnalysis, ids)
	for _, id := range ids {
		if t, err := a.Store.GetTransmissionByAnalysis(ctx, id); err == nil {
			a.takeOneTimeKey(t.ID)
		}
	}
}

// CancelFindingJudgements は、検出結果の待機中・実行中の判定を中止し、中止した件数を返す。
func (a *Analyzer) CancelFindingJudgements(ctx context.Context, findingID int64) (int, error) {
	ids, err := a.Store.CancelFindingJudgements(ctx, findingID)
	if err != nil {
		return 0, err
	}
	a.abort(jobJudgement, ids)
	return len(ids), nil
}

// CancelRunJudgements は、スキャンの検出結果の待機中・実行中の判定をまとめて中止し、中止した件数を返す。
func (a *Analyzer) CancelRunJudgements(ctx context.Context, runID int64) (int, error) {
	ids, err := a.Store.CancelRunJudgements(ctx, runID)
	if err != nil {
		return 0, err
	}
	a.abort(jobJudgement, ids)
	return len(ids), nil
}

// errCanceledAfterSend は、外部 AI に送ったあとで中止した送信ログに残す理由。
const errCanceledAfterSend = "送ったあとに中止しました（内容は外部に送られています）"
