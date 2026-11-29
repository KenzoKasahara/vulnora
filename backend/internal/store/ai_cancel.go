package store

import (
	"context"
	"database/sql"
	"errors"
)

// AI の解析と判定の中止（Issue #140）。

// StatusCanceled は、利用者が中止した解析・判定の状態。
const StatusCanceled = "canceled"

// ErrNotQueued は、始めようとした解析・判定が待機中でなくなっていた（中止された）ことを表す。
var ErrNotQueued = errors.New("待機中ではありません")

// ErrNotRunning は、結果を書こうとした解析・判定が実行中でなくなっていた（中止された）ことを表す。
var ErrNotRunning = errors.New("実行中ではありません")

// transmissionCanceledMsg は、送る前に中止した送信ログに残す理由。
const transmissionCanceledMsg = "送る前に中止しました"

// 中止の対象の絞り方。どちらも引数を1つ取る。
const (
	cancelByFinding = `finding_id = ?`
	cancelByRun     = `finding_id IN (SELECT id FROM findings WHERE scan_run_id = ?)`
)

// 中止に使う SQL の頭の部分。後ろに cancelByFinding か cancelByRun を付ける（定数の式だけでつなぐ）。
const (
	cancelTransmissionsSQL = `UPDATE ai_transmissions SET status = ?, error = ?, updated_at = ?
		WHERE status = ? AND analysis_id IN (SELECT id FROM ai_analyses WHERE status IN (?, ?) AND `
	cancelAnalysesSQL = `UPDATE ai_analyses SET status = ?, error = '', finished_at = ?, updated_at = ?
		WHERE status IN (?, ?) AND `
	cancelJudgementsSQL = `UPDATE priority_judgements SET status = ?, error = '', finished_at = ?, updated_at = ?
		WHERE status IN (?, ?) AND `
)

// cancelScope は、中止の対象（検出結果1件か、スキャン全体）ごとの SQL。
type cancelScope struct {
	transmissions, analyses, judgements string
}

var (
	cancelFinding = cancelScope{
		transmissions: cancelTransmissionsSQL + cancelByFinding + `)`,
		analyses:      cancelAnalysesSQL + cancelByFinding + ` RETURNING id`,
		judgements:    cancelJudgementsSQL + cancelByFinding + ` RETURNING id`,
	}
	cancelRun = cancelScope{
		transmissions: cancelTransmissionsSQL + cancelByRun + `)`,
		analyses:      cancelAnalysesSQL + cancelByRun + ` RETURNING id`,
		judgements:    cancelJudgementsSQL + cancelByRun + ` RETURNING id`,
	}
)

// CancelFindingAnalyses は、検出結果の待機中・実行中の解析を中止し、中止した解析の ID を返す。
func (s *Store) CancelFindingAnalyses(ctx context.Context, findingID int64) ([]int64, error) {
	return s.cancelAnalyses(ctx, cancelFinding, findingID)
}

// CancelRunAnalyses は、スキャンの検出結果の待機中・実行中の解析をまとめて中止し、中止した解析の ID を返す。
func (s *Store) CancelRunAnalyses(ctx context.Context, runID int64) ([]int64, error) {
	return s.cancelAnalyses(ctx, cancelRun, runID)
}

// cancelAnalyses は、scope に当たる待機中・実行中の解析を canceled にする。
// 外部 AI の解析で、送信ログがまだ送る前（confirmed）なら、送信ログも送る前に止めた（failed）にする。
// すでに送った（sent）送信ログは変えない（内容は外に出た扱いのまま）。
func (s *Store) cancelAnalyses(ctx context.Context, scope cancelScope, arg int64) ([]int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.ts()
	if _, err := tx.ExecContext(ctx, scope.transmissions,
		TransmissionFailed, transmissionCanceledMsg, now,
		TransmissionConfirmed, StatusQueued, StatusRunning, arg); err != nil {
		return nil, err
	}
	ids, err := cancelReturning(ctx, tx, scope.analyses, StatusCanceled, now, now, StatusQueued, StatusRunning, arg)
	if err != nil {
		return nil, err
	}
	return ids, tx.Commit()
}

// CancelFindingJudgements は、検出結果の待機中・実行中の判定を中止し、中止した判定の ID を返す。
func (s *Store) CancelFindingJudgements(ctx context.Context, findingID int64) ([]int64, error) {
	return s.cancelJudgements(ctx, cancelFinding, findingID)
}

// CancelRunJudgements は、スキャンの検出結果の待機中・実行中の判定をまとめて中止し、中止した判定の ID を返す。
func (s *Store) CancelRunJudgements(ctx context.Context, runID int64) ([]int64, error) {
	return s.cancelJudgements(ctx, cancelRun, runID)
}

func (s *Store) cancelJudgements(ctx context.Context, scope cancelScope, arg int64) ([]int64, error) {
	now := s.ts()
	return cancelReturning(ctx, s.db, scope.judgements, StatusCanceled, now, now, StatusQueued, StatusRunning, arg)
}

// cancelReturning は UPDATE ... RETURNING id を実行し、更新した行の ID を返す。
func cancelReturning(ctx context.Context, q queryer, query string, args ...any) ([]int64, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// oneRow は、1行だけ更新したはずの結果を確かめる。更新した行が無ければ none を返す。
func oneRow(res sql.Result, err error, none error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return none
	}
	return nil
}
