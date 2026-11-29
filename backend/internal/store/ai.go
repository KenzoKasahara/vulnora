package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// --- 設定 ---

// GetSetting は設定値を返す。無ければ ok が false。
func (s *Store) GetSetting(ctx context.Context, key string) (value string, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

// SetSettings は設定値をまとめて保存する。
func (s *Store) SetSettings(ctx context.Context, kv map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.ts()
	for k, v := range kv {
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, created_at, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, k, v, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteSettings は設定値をまとめて消す。無いキーは飛ばす。
func (s *Store) DeleteSettings(ctx context.Context, keys ...string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, k); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- プロンプト ---

// Prompt はプロンプトの1つの版。
type Prompt struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Version    int       `json:"version"`
	SystemText string    `json:"systemText"`
	CreatedAt  time.Time `json:"createdAt"`
}

// LatestPrompt は最新の版を返す。
func (s *Store) LatestPrompt(ctx context.Context, name string) (Prompt, error) {
	var p Prompt
	var created string
	err := s.db.QueryRowContext(ctx, `SELECT id, name, version, system_text, created_at FROM prompts WHERE name = ? ORDER BY version DESC LIMIT 1`, name).
		Scan(&p.ID, &p.Name, &p.Version, &p.SystemText, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Prompt{}, ErrNotFound
	}
	if err != nil {
		return Prompt{}, err
	}
	p.CreatedAt = mustTime(created)
	return p, nil
}

// ListPromptVersions は版を新しい順に返す。
func (s *Store) ListPromptVersions(ctx context.Context, name string, offset, limit int) ([]Prompt, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM prompts WHERE name = ?`, name).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, version, system_text, created_at FROM prompts WHERE name = ? ORDER BY version DESC LIMIT ? OFFSET ?`,
		name, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Prompt{}
	for rows.Next() {
		var p Prompt
		var created string
		if err := rows.Scan(&p.ID, &p.Name, &p.Version, &p.SystemText, &created); err != nil {
			return nil, 0, err
		}
		p.CreatedAt = mustTime(created)
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// AddPromptVersion は新しい版を追加する。既存の版は変更しない。
func (s *Store) AddPromptVersion(ctx context.Context, name, systemText string) (Prompt, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Prompt{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) + 1 FROM prompts WHERE name = ?`, name).Scan(&version); err != nil {
		return Prompt{}, err
	}
	now := s.ts()
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO prompts (name, version, system_text, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
		RETURNING id`,
		name, version, systemText, now, now).Scan(&id); err != nil {
		return Prompt{}, err
	}
	if err := tx.Commit(); err != nil {
		return Prompt{}, err
	}
	return Prompt{ID: id, Name: name, Version: version, SystemText: systemText, CreatedAt: mustTime(now)}, nil
}

// EnsurePrompt は版が1つも無ければ、初期の版を登録する。
func (s *Store) EnsurePrompt(ctx context.Context, name, systemText string) error {
	if _, err := s.LatestPrompt(ctx, name); !errors.Is(err, ErrNotFound) {
		return err
	}
	_, err := s.AddPromptVersion(ctx, name, systemText)
	return err
}

// --- AI 解析 ---

// Evidence は AI が示した根拠のうち、ファイルと行の実在を確認できたもの。
type Evidence struct {
	FilePath string `json:"filePath"`
	Line     int    `json:"line"`
	Note     string `json:"note"`
}

// DocumentRef は、解析で AI に渡した文書の箇所（Issue #63）。本文は持たない。
type DocumentRef struct {
	DocumentID int64  `json:"documentId"`
	Name       string `json:"name"`
	// Heading は箇所の見出し。見出しが無ければ空。
	Heading   string `json:"heading"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
}

// Analysis は検出結果1件に対する AI の解析。内容は提案で、検出結果の優先度やステータスは変えない。
type Analysis struct {
	ID              int64      `json:"id"`
	FindingID       int64      `json:"findingId"`
	ProjectID       int64      `json:"projectId"`
	PromptID        int64      `json:"promptId"`
	PromptVersion   int        `json:"promptVersion"`
	Provider        string     `json:"provider"`
	Model           string     `json:"model"`
	Status          string     `json:"status"`
	Summary         string     `json:"summary"`
	Impact          string     `json:"impact"`
	Remediation     string     `json:"remediation"`
	FPLikelihood    string     `json:"falsePositiveLikelihood"`
	FPReason        string     `json:"falsePositiveReason"`
	Evidence        []Evidence `json:"evidence"`
	EvidenceDropped int        `json:"evidenceDropped"`
	// DocumentRefs は AI に渡した文書の箇所。渡していなければ空の配列。
	DocumentRefs []DocumentRef `json:"documentRefs"`
	Error        string        `json:"error"`
	InputTokens  int           `json:"inputTokens"`
	OutputTokens int           `json:"outputTokens"`
	StartedAt    *time.Time    `json:"startedAt"`
	FinishedAt   *time.Time    `json:"finishedAt"`
	CreatedAt    time.Time     `json:"createdAt"`
}

// AnalysisResult は解析が成功したときに保存する内容。
type AnalysisResult struct {
	Summary, Impact, Remediation, FPLikelihood, FPReason string
	Evidence                                             []Evidence
	EvidenceDropped                                      int
	DocumentRefs                                         []DocumentRef
	InputTokens, OutputTokens                            int
}

// AnalysisCounts は状態ごとの件数。
type AnalysisCounts struct {
	Queued    int `json:"queued"`
	Running   int `json:"running"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
	// Canceled は利用者が中止したもの（Issue #140）。
	Canceled int `json:"canceled"`
}

// ErrAnalysisActive は同じ検出結果の解析が待機中か実行中であることを表す。
var ErrAnalysisActive = errors.New("この検出結果の解析は実行中です")

// CreateAnalysis は検出結果1件の解析を queued で登録する。
func (s *Store) CreateAnalysis(ctx context.Context, findingID, promptID int64, provider string) (int64, error) {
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
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_analyses WHERE finding_id = ? AND status IN (?, ?)`,
		findingID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return 0, err
	}
	if active > 0 {
		return 0, ErrAnalysisActive
	}
	now := s.ts()
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO ai_analyses (finding_id, project_id, prompt_id, provider, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		RETURNING id`, findingID, projectID, promptID, provider, StatusQueued, now, now).Scan(&id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// EnqueueRunAnalyses はスキャンの検出結果のうち、優先度（利用者の上書き後）が maxPriority 以上（数値が小さい）で、
// 解析が待機中・実行中・成功済みのものが無いものを、優先度の高い順に最大 limit 件登録する。
func (s *Store) EnqueueRunAnalyses(ctx context.Context, runID int64, maxPriority int, promptID int64, provider string, limit int) (int, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `INSERT INTO ai_analyses (finding_id, project_id, prompt_id, provider, status, created_at, updated_at)
		SELECT f.id, f.project_id, ?, ?, ?, ?, ?
		FROM `+findingFrom+`
		WHERE f.scan_run_id = ? AND `+effectivePriority+` <= ?
		  AND NOT EXISTS (SELECT 1 FROM ai_analyses a WHERE a.finding_id = f.id AND a.status IN (?, ?, ?))
		ORDER BY `+effectivePriority+`, f.id
		LIMIT ?`,
		promptID, provider, StatusQueued, now, now,
		runID, maxPriority,
		StatusQueued, StatusRunning, StatusSucceeded,
		limit)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

const analysisColumns = `a.id, a.finding_id, a.project_id, a.prompt_id, p.version, a.provider, a.model, a.status, a.summary, a.impact, a.remediation,
	a.fp_likelihood, a.fp_reason, a.evidence, a.evidence_dropped, a.document_refs, a.error, a.input_tokens, a.output_tokens, a.started_at, a.finished_at, a.created_at`

func scanAnalysis(sc interface{ Scan(...any) error }) (Analysis, error) {
	var a Analysis
	var evidence, refs, created string
	var started, finished sql.NullString
	if err := sc.Scan(&a.ID, &a.FindingID, &a.ProjectID, &a.PromptID, &a.PromptVersion, &a.Provider, &a.Model, &a.Status, &a.Summary, &a.Impact, &a.Remediation,
		&a.FPLikelihood, &a.FPReason, &evidence, &a.EvidenceDropped, &refs, &a.Error, &a.InputTokens, &a.OutputTokens, &started, &finished, &created); err != nil {
		return Analysis{}, err
	}
	if err := json.Unmarshal([]byte(evidence), &a.Evidence); err != nil || a.Evidence == nil {
		a.Evidence = []Evidence{}
	}
	if err := json.Unmarshal([]byte(refs), &a.DocumentRefs); err != nil || a.DocumentRefs == nil {
		a.DocumentRefs = []DocumentRef{}
	}
	a.StartedAt, a.FinishedAt, a.CreatedAt = parseTime(started), parseTime(finished), mustTime(created)
	return a, nil
}

// GetAnalysis は解析を1件返す。
func (s *Store) GetAnalysis(ctx context.Context, id int64) (Analysis, error) {
	a, err := scanAnalysis(s.db.QueryRowContext(ctx, `SELECT `+analysisColumns+` FROM ai_analyses a JOIN prompts p ON p.id = a.prompt_id WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Analysis{}, ErrNotFound
	}
	return a, err
}

// ListAnalyses は検出結果の解析を新しい順に返す。
func (s *Store) ListAnalyses(ctx context.Context, findingID int64, offset, limit int) ([]Analysis, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_analyses WHERE finding_id = ?`, findingID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+analysisColumns+` FROM ai_analyses a JOIN prompts p ON p.id = a.prompt_id
		WHERE a.finding_id = ? ORDER BY a.id DESC LIMIT ? OFFSET ?`, findingID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Analysis{}
	for rows.Next() {
		a, err := scanAnalysis(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// CountRunAnalyses はスキャンの検出結果について、最新の解析の状態ごとの件数を返す。
func (s *Store) CountRunAnalyses(ctx context.Context, runID int64) (AnalysisCounts, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.status, COUNT(*) FROM ai_analyses a
		WHERE a.id IN (SELECT MAX(x.id) FROM ai_analyses x JOIN findings f ON f.id = x.finding_id WHERE f.scan_run_id = ? GROUP BY x.finding_id)
		GROUP BY a.status`, runID)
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

// NextQueuedAnalysis は最も古い queued の解析IDを返す。無ければ 0。
func (s *Store) NextQueuedAnalysis(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM ai_analyses WHERE status = ? ORDER BY id LIMIT 1`, StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// StartAnalysis は待機中の解析を running にし、実際に使うプロンプトの版とモデルを記録する。
// 待機中でなくなっていたら（中止された。Issue #140）ErrNotQueued を返す。
func (s *Store) StartAnalysis(ctx context.Context, id, promptID int64, model string) error {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE ai_analyses SET status = ?, prompt_id = ?, model = ?, started_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
		StatusRunning, promptID, model, now, now, id, StatusQueued)
	return oneRow(res, err, ErrNotQueued)
}

// FinishAnalysis は成功した解析の結果を保存する。実行中でなくなっていたら（中止された）保存せず ErrNotRunning を返す。
func (s *Store) FinishAnalysis(ctx context.Context, id int64, r AnalysisResult) error {
	ev := r.Evidence
	if ev == nil {
		ev = []Evidence{}
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	refs := r.DocumentRefs
	if refs == nil {
		refs = []DocumentRef{}
	}
	rb, err := json.Marshal(refs)
	if err != nil {
		return err
	}
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE ai_analyses SET status = ?, summary = ?, impact = ?, remediation = ?, fp_likelihood = ?, fp_reason = ?,
		evidence = ?, evidence_dropped = ?, document_refs = ?, input_tokens = ?, output_tokens = ?, error = '', finished_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
		StatusSucceeded, r.Summary, r.Impact, r.Remediation, r.FPLikelihood, r.FPReason,
		string(b), r.EvidenceDropped, string(rb), r.InputTokens, r.OutputTokens, now, now, id, StatusRunning)
	return oneRow(res, err, ErrNotRunning)
}

// FailAnalysis は待機中・実行中の解析を failed にする。中止したもの（Issue #140）は変えない。
// msg に AI の出力や顧客コードを入れないこと。
func (s *Store) FailAnalysis(ctx context.Context, id int64, msg string, inputTokens, outputTokens int) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE ai_analyses SET status = ?, error = ?, input_tokens = ?, output_tokens = ?, finished_at = ?, updated_at = ?
		WHERE id = ? AND status IN (?, ?)`,
		StatusFailed, msg, inputTokens, outputTokens, now, now, id, StatusQueued, StatusRunning)
	return err
}

// FailInterruptedAnalyses は起動時に、前回の実行中に止まった解析を failed にする。待機中のものはそのまま実行する。
func (s *Store) FailInterruptedAnalyses(ctx context.Context) (int64, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE ai_analyses SET status = ?, error = ?, finished_at = ?, updated_at = ? WHERE status = ?`,
		StatusFailed, "中断（アプリの再起動）", now, now, StatusRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
