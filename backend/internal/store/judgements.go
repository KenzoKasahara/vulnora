package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Judgement は検出結果1件に対する、構成図を考慮した優先度の判定（Issue #38）。
// 内容は提案で、検出結果の優先度やステータスは変えない。
type Judgement struct {
	ID        int64  `json:"id"`
	FindingID int64  `json:"findingId"`
	ProjectID int64  `json:"projectId"`
	Model     string `json:"model"`
	Status    string `json:"status"`
	// Priority は提案の優先度（0〜3、P0〜P3）。成功していなければ nil。
	Priority *int `json:"priority"`
	// 確信度は 0〜1。選択肢への確率の偏りで、正解率ではない。
	PriorityConfidence float64 `json:"priorityConfidence"`
	// Component は構成図の中で該当すると判定した部品。分からなければ空。
	Component           string  `json:"component"`
	ComponentConfidence float64 `json:"componentConfidence"`
	// Exposure は external（外部から届く）、internal（内部だけ）、unknown。
	Exposure           string  `json:"exposure"`
	ExposureConfidence float64 `json:"exposureConfidence"`
	DiagramOrigin      string  `json:"diagramOrigin"`
	// DiagramInferred は、推定で作った構成図をもとにした判定なら true。
	DiagramInferred bool       `json:"diagramInferred"`
	Error           string     `json:"error"`
	InputTokens     int        `json:"inputTokens"`
	StartedAt       *time.Time `json:"startedAt"`
	FinishedAt      *time.Time `json:"finishedAt"`
	CreatedAt       time.Time  `json:"createdAt"`
}

// JudgementResult は判定が成功したときに保存する内容。
type JudgementResult struct {
	Priority            int
	PriorityConfidence  float64
	Component           string
	ComponentConfidence float64
	Exposure            string
	ExposureConfidence  float64
	InputTokens         int
}

// ErrJudgementActive は同じ検出結果の判定が待機中か実行中であることを表す。
var ErrJudgementActive = errors.New("この検出結果の判定は実行中です")

// CreateJudgement は検出結果1件の判定を queued で登録する。
func (s *Store) CreateJudgement(ctx context.Context, findingID int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var projectID int64
	err = tx.QueryRowContext(ctx, `SELECT project_id FROM findings WHERE id = ?`, findingID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM priority_judgements WHERE finding_id = ? AND status IN (?, ?)`,
		findingID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return 0, err
	}
	if active > 0 {
		return 0, ErrJudgementActive
	}
	now := s.ts()
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO priority_judgements (finding_id, project_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
		RETURNING id`,
		findingID, projectID, StatusQueued, now, now).Scan(&id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// EnqueueRunJudgements はスキャンの検出結果のうち、優先度（利用者の上書き後）が maxPriority 以上（数値が小さい）で、
// 判定が待機中・実行中・成功済みのものが無いものを、優先度の高い順に最大 limit 件登録する。
func (s *Store) EnqueueRunJudgements(ctx context.Context, runID int64, maxPriority, limit int) (int, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `INSERT INTO priority_judgements (finding_id, project_id, status, created_at, updated_at)
		SELECT f.id, f.project_id, ?, ?, ?
		FROM `+findingFrom+`
		WHERE f.scan_run_id = ? AND `+effectivePriority+` <= ?
		  AND NOT EXISTS (SELECT 1 FROM priority_judgements j WHERE j.finding_id = f.id AND j.status IN (?, ?, ?))
		ORDER BY `+effectivePriority+`, f.id
		LIMIT ?`,
		StatusQueued, now, now,
		runID, maxPriority,
		StatusQueued, StatusRunning, StatusSucceeded,
		limit)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

const judgementColumns = `id, finding_id, project_id, model, status, priority, priority_confidence, component, component_confidence,
	exposure, exposure_confidence, diagram_origin, diagram_inferred, error, input_tokens, started_at, finished_at, created_at`

func scanJudgement(sc interface{ Scan(...any) error }) (Judgement, error) {
	var j Judgement
	var priority sql.NullInt64
	var inferred int
	var created string
	var started, finished sql.NullString
	if err := sc.Scan(&j.ID, &j.FindingID, &j.ProjectID, &j.Model, &j.Status, &priority, &j.PriorityConfidence, &j.Component, &j.ComponentConfidence,
		&j.Exposure, &j.ExposureConfidence, &j.DiagramOrigin, &inferred, &j.Error, &j.InputTokens, &started, &finished, &created); err != nil {
		return Judgement{}, err
	}
	j.Priority = intPtr(priority)
	j.DiagramInferred = inferred != 0
	j.StartedAt, j.FinishedAt, j.CreatedAt = parseTime(started), parseTime(finished), mustTime(created)
	return j, nil
}

// GetJudgement は判定を1件返す。
func (s *Store) GetJudgement(ctx context.Context, id int64) (Judgement, error) {
	j, err := scanJudgement(s.db.QueryRowContext(ctx, `SELECT `+judgementColumns+` FROM priority_judgements WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Judgement{}, ErrNotFound
	}
	return j, err
}

// ListJudgements は検出結果の判定を新しい順に返す。
func (s *Store) ListJudgements(ctx context.Context, findingID int64, offset, limit int) ([]Judgement, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM priority_judgements WHERE finding_id = ?`, findingID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+judgementColumns+` FROM priority_judgements WHERE finding_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`,
		findingID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Judgement{}
	for rows.Next() {
		j, err := scanJudgement(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, j)
	}
	return out, total, rows.Err()
}

// CountRunJudgements はスキャンの検出結果について、最新の判定の状態ごとの件数を返す。
func (s *Store) CountRunJudgements(ctx context.Context, runID int64) (AnalysisCounts, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT j.status, COUNT(*) FROM priority_judgements j
		WHERE j.id IN (SELECT MAX(x.id) FROM priority_judgements x JOIN findings f ON f.id = x.finding_id WHERE f.scan_run_id = ? GROUP BY x.finding_id)
		GROUP BY j.status`, runID)
	if err != nil {
		return AnalysisCounts{}, err
	}
	defer rows.Close()
	var c AnalysisCounts
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return AnalysisCounts{}, err
		}
		switch st {
		case StatusQueued:
			c.Queued = n
		case StatusRunning:
			c.Running = n
		case StatusSucceeded:
			c.Succeeded = n
		case StatusFailed:
			c.Failed = n
		case StatusCanceled:
			c.Canceled = n
		}
	}
	return c, rows.Err()
}

// NextQueuedJudgement は最も古い queued の判定の ID を返す。無ければ 0。
func (s *Store) NextQueuedJudgement(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM priority_judgements WHERE status = ? ORDER BY id LIMIT 1`, StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// StartJudgement は待機中の判定を running にし、使うモデルを記録する。
// 待機中でなくなっていたら（中止された。Issue #140）ErrNotQueued を返す。
func (s *Store) StartJudgement(ctx context.Context, id int64, model string) error {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE priority_judgements SET status = ?, model = ?, started_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
		StatusRunning, model, now, now, id, StatusQueued)
	return oneRow(res, err, ErrNotQueued)
}

// SetJudgementDiagram は判定に使う構成図の入手元と、推定かどうかを記録する。
func (s *Store) SetJudgementDiagram(ctx context.Context, id int64, origin string, inferred bool) error {
	v := 0
	if inferred {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE priority_judgements SET diagram_origin = ?, diagram_inferred = ?, updated_at = ? WHERE id = ?`,
		origin, v, s.ts(), id)
	return err
}

// FinishJudgement は成功した判定の結果を保存する。findings と finding_tracks には触れない。
// 実行中でなくなっていたら（中止された。Issue #140）保存せず ErrNotRunning を返す。
func (s *Store) FinishJudgement(ctx context.Context, id int64, r JudgementResult) error {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE priority_judgements SET status = ?, priority = ?, priority_confidence = ?,
		component = ?, component_confidence = ?, exposure = ?, exposure_confidence = ?, input_tokens = ?, error = '', finished_at = ?, updated_at = ?
		WHERE id = ? AND status = ?`,
		StatusSucceeded, r.Priority, r.PriorityConfidence, r.Component, r.ComponentConfidence, r.Exposure, r.ExposureConfidence, r.InputTokens, now, now, id, StatusRunning)
	return oneRow(res, err, ErrNotRunning)
}

// FailJudgement は待機中・実行中の判定を failed にする。中止したもの（Issue #140）は変えない。
// msg にモデルの出力や顧客コードを入れないこと。
func (s *Store) FailJudgement(ctx context.Context, id int64, msg string, inputTokens int) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE priority_judgements SET status = ?, error = ?, input_tokens = ?, finished_at = ?, updated_at = ?
		WHERE id = ? AND status IN (?, ?)`,
		StatusFailed, msg, inputTokens, now, now, id, StatusQueued, StatusRunning)
	return err
}

// FailInterruptedJudgements は起動時に、前回の実行中に止まった判定を failed にする。待機中のものはそのまま実行する。
func (s *Store) FailInterruptedJudgements(ctx context.Context) (int64, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE priority_judgements SET status = ?, error = ?, finished_at = ?, updated_at = ? WHERE status = ?`,
		StatusFailed, "中断（アプリの再起動）", now, now, StatusRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
