package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// スキャンの状態。
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusPartial   = "partial" // 一部のツールが失敗した
	StatusFailed    = "failed"
)

// ScanRun は1回のスキャン。
type ScanRun struct {
	ID         int64      `json:"id"`
	ProjectID  int64      `json:"projectId"`
	Status     string     `json:"status"`
	Error      string     `json:"error"`
	StartedAt  *time.Time `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
	CreatedAt  time.Time  `json:"createdAt"`
	Tasks      []ScanTask `json:"tasks"`
	Counts     Counts     `json:"counts"`
	// スキャンで使った EPSS・KEV のデータと閾値（Issue #52）。データを取得していなければ空と nil。
	EPSSDate      string   `json:"epssDate"`
	KEVVersion    string   `json:"kevVersion"`
	EPSSThreshold *float64 `json:"epssThreshold"`
	// SourceKey はスキャンが対象にしたソース（Issue #54）。再実行のときに今のソースと比べる。画面には出さない。
	SourceKey string `json:"-"`
	// Kind はスキャンの種類（Issue #76）。recheck は、SBOM と脆弱性 DB の照合だけをやり直したもの。
	Kind string `json:"kind"`
	// BaseRunID は再照合の元のスキャン。全体のスキャンは nil。
	BaseRunID *int64 `json:"baseRunId"`
	// HasSBOM は、SBOM を残してあり、再照合の元にできるか。
	HasSBOM bool `json:"hasSbom"`
	// Scope はスキャンで使った条件（Issue #248。internal/scanscope の JSON）。条件なしのスキャンは nil（API では null）。
	Scope json.RawMessage `json:"scope"`
	// ScopeIncludeRe と ScopeExcludeRe は、受け付けたときに写した条件の正規表現（Issue #248）。
	// ファイルを選ぶとき（再実行を含む）も差分の SQL も、この同じ正規表現を使う。画面には出さない。
	ScopeIncludeRe string `json:"-"`
	ScopeExcludeRe string `json:"-"`
}

// RunScope はスキャンを受け付けるときに写す条件（Issue #248）。Raw は internal/scanscope の JSON（空なら条件なし）、
// IncludeRe と ExcludeRe はその正規表現（空ならその側の条件なし）。差分の SQL が使う。
type RunScope struct {
	Raw, IncludeRe, ExcludeRe string
}

// スキャンの種類（Issue #76）。
const (
	KindScan    = "scan"    // 全体のスキャン
	KindRecheck = "recheck" // SBOM と脆弱性 DB の照合のやり直し
)

// ErrNoSBOM は、元にするスキャンに SBOM が無く、再照合できないことを表す。
var ErrNoSBOM = errors.New("再照合できるスキャンがありません。新しくスキャンしてください（SBOM は、この機能を入れたあとのスキャンで残ります）")

// ErrScanActive は、同じプロジェクトでスキャンが実行中であることを表す。
var ErrScanActive = errors.New("このプロジェクトのスキャンは実行中です")

// ScanTask はスキャン内のツール1つ分の実行。
type ScanTask struct {
	ID           int64      `json:"id"`
	Tool         string     `json:"tool"`
	Category     string     `json:"category"`
	Status       string     `json:"status"`
	Image        string     `json:"image"`
	ExitCode     *int       `json:"exitCode"`
	FindingCount int        `json:"findingCount"`
	Error        string     `json:"error"`
	StartedAt    *time.Time `json:"startedAt"`
	FinishedAt   *time.Time `json:"finishedAt"`
	// Attempt は何回目の実行か。再実行（Issue #54）のたびに増える。
	Attempt int `json:"attempt"`
}

// Counts は優先度ごとの検出件数。
type Counts struct {
	P0    int `json:"p0"`
	P1    int `json:"p1"`
	P2    int `json:"p2"`
	P3    int `json:"p3"`
	Total int `json:"total"`
}

// NewTask はスキャン作成時に登録するタスク。
type NewTask struct {
	Tool, Category, Image string
}

// ErrNothingToRetry は、再実行できる（失敗した）ツールがスキャンに無いことを表す。
var ErrNothingToRetry = errors.New("再実行できるツールがありません")

// CreateScanRun はスキャンとタスクを queued で登録する。対象のソースは記録しない（再実行できないスキャンになる）。条件はなし。
func (s *Store) CreateScanRun(ctx context.Context, projectID int64, tasks []NewTask) (int64, error) {
	return s.CreateScanRunFor(ctx, projectID, "", RunScope{}, tasks)
}

// CreateScanRunFor はスキャンとタスクを queued で登録し、対象にしたソース（sourceKey）と、使う条件の写し（scope。Issue #248）を記録する。
func (s *Store) CreateScanRunFor(ctx context.Context, projectID int64, sourceKey string, scope RunScope, tasks []NewTask) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.ts()
	var runID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO scan_runs (project_id, status, source_key, scope, scope_include_re, scope_exclude_re, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id`,
		projectID, StatusQueued, sourceKey, scope.Raw, scope.IncludeRe, scope.ExcludeRe, now, now).Scan(&runID); err != nil {
		return 0, err
	}
	for _, t := range tasks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_tasks (scan_run_id, tool, category, status, image, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, runID, t.Tool, t.Category, StatusQueued, t.Image, now, now); err != nil {
			return 0, err
		}
	}
	return runID, tx.Commit()
}

// SetScanRunSBOM は、スキャンが SBOM を残したことを記録する（Issue #76）。
func (s *Store) SetScanRunSBOM(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scan_runs SET has_sbom = 1, updated_at = ? WHERE id = ?`, s.ts(), id)
	return err
}

// LatestFinishedScan は、プロジェクトの終わったスキャン（成功か一部失敗）のうち最も新しいものの ID を返す。無ければ 0。
func (s *Store) LatestFinishedScan(ctx context.Context, projectID int64) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM scan_runs WHERE project_id = ? AND status IN (?, ?) ORDER BY id DESC LIMIT 1`,
		projectID, StatusSucceeded, StatusPartial).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// CreateRecheckRun は、baseID のスキャンを元に、SBOM の再照合（Issue #76）を queued で登録する。
//
// SCA（scaTool）のタスクだけを queued にし、イメージは今のもの（image）を使う。ほかのツールのタスクと検出結果は、
// 元のスキャンから写す（コードが変わっていなければ結果も変わらないため、実行し直さない）。元のスキャンは書き換えない。
// 写した検出結果は新しい ID になる。ステータスなどの管理情報は識別子ごとに持っているので、そのまま引き継がれる。
// 条件（Issue #248）も元のスキャンのものを写す（写した検出結果と同じ条件で比べるため）。
// 元のスキャンに SBOM が無い、または終わっていなければ ErrNoSBOM、プロジェクトでスキャンが実行中なら ErrScanActive。
func (s *Store) CreateRecheckRun(ctx context.Context, baseID int64, scaTool, image string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var projectID int64
	var status, sourceKey string
	var hasSBOM bool
	err = tx.QueryRowContext(ctx, `SELECT project_id, status, source_key, has_sbom FROM scan_runs WHERE id = ?`, baseID).
		Scan(&projectID, &status, &sourceKey, &hasSBOM)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if !hasSBOM || (status != StatusSucceeded && status != StatusPartial) {
		return 0, ErrNoSBOM
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_runs WHERE project_id = ? AND status IN (?, ?)`,
		projectID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return 0, err
	}
	if active > 0 {
		return 0, ErrScanActive
	}
	now := s.ts()
	var runID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO scan_runs (project_id, status, source_key, kind, base_run_id, scope, scope_include_re, scope_exclude_re, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, scope, scope_include_re, scope_exclude_re, ?, ? FROM scan_runs WHERE id = ?
		RETURNING id`, projectID, StatusQueued, sourceKey, KindRecheck, baseID, now, now, baseID).Scan(&runID); err != nil {
		return 0, err
	}
	// SCA 以外のタスクは、元のスキャンの結果のまま写す。
	if _, err := tx.ExecContext(ctx, `INSERT INTO scan_tasks
		(scan_run_id, tool, category, status, image, exit_code, finding_count, error, started_at, finished_at, attempt, created_at, updated_at)
		SELECT ?, tool, category, status, image, exit_code, finding_count, error, started_at, finished_at, attempt, ?, ?
		FROM scan_tasks WHERE scan_run_id = ? AND tool != ? ORDER BY id`, runID, now, now, baseID, scaTool); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO scan_tasks (scan_run_id, tool, category, status, image, created_at, updated_at)
		SELECT ?, tool, category, ?, ?, ?, ? FROM scan_tasks WHERE scan_run_id = ? AND tool = ?`,
		runID, StatusQueued, image, now, now, baseID, scaTool); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings
		(scan_run_id, project_id, tool, category, rule_id, title, message, severity, priority, file_path, start_line, end_line,
		 package_name, installed_version, fixed_version, cve_id, reference_url, fingerprint, epss, kev, priority_boost, created_at, updated_at)
		SELECT ?, project_id, tool, category, rule_id, title, message, severity, priority, file_path, start_line, end_line,
		 package_name, installed_version, fixed_version, cve_id, reference_url, fingerprint, epss, kev, priority_boost, ?, ?
		FROM findings WHERE scan_run_id = ? AND tool != ? ORDER BY id`, runID, now, now, baseID, scaTool); err != nil {
		return 0, err
	}
	return runID, tx.Commit()
}

// GetScanRun はスキャンをタスクと件数つきで返す。
func (s *Store) GetScanRun(ctx context.Context, id int64) (ScanRun, error) {
	var r ScanRun
	var started, finished sql.NullString
	var created string
	var threshold sql.NullFloat64
	var base sql.NullInt64
	var scope string
	err := s.db.QueryRowContext(ctx, `SELECT id, project_id, status, error, started_at, finished_at, created_at,
		epss_date, kev_version, epss_threshold, source_key, kind, base_run_id, has_sbom, scope, scope_include_re, scope_exclude_re
		FROM scan_runs WHERE id = ?`, id).
		Scan(&r.ID, &r.ProjectID, &r.Status, &r.Error, &started, &finished, &created, &r.EPSSDate, &r.KEVVersion, &threshold, &r.SourceKey,
			&r.Kind, &base, &r.HasSBOM, &scope, &r.ScopeIncludeRe, &r.ScopeExcludeRe)
	if base.Valid {
		r.BaseRunID = &base.Int64
	}
	if scope != "" {
		r.Scope = json.RawMessage(scope)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ScanRun{}, ErrNotFound
	}
	if err != nil {
		return ScanRun{}, err
	}
	r.StartedAt, r.FinishedAt, r.CreatedAt = parseTime(started), parseTime(finished), mustTime(created)
	if threshold.Valid {
		r.EPSSThreshold = &threshold.Float64
	}
	if r.Tasks, err = s.ListScanTasks(ctx, id); err != nil {
		return ScanRun{}, err
	}
	if r.Counts, err = s.countFindings(ctx, id); err != nil {
		return ScanRun{}, err
	}
	return r, nil
}

// ListScanRuns はプロジェクトのスキャンを新しい順に返す。
func (s *Store) ListScanRuns(ctx context.Context, projectID int64, offset, limit int) ([]ScanRun, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_runs WHERE project_id = ?`, projectID).Scan(&total); err != nil {
		return nil, 0, err
	}
	ids, err := s.scanRunIDs(ctx, projectID, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	out := []ScanRun{}
	for _, id := range ids {
		r, err := s.GetScanRun(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, nil
}

// scanRunIDs は ListScanRuns の対象の ID を返す。GetScanRun を呼ぶ前に rows を閉じるため、関数を分けている。
func (s *Store) scanRunIDs(ctx context.Context, projectID int64, offset, limit int) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM scan_runs WHERE project_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, projectID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListScanTasks はスキャンのタスクを登録順に返す。
func (s *Store) ListScanTasks(ctx context.Context, runID int64) ([]ScanTask, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, tool, category, status, image, exit_code, finding_count, error, started_at, finished_at, attempt
		FROM scan_tasks WHERE scan_run_id = ? ORDER BY id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanTask{}
	for rows.Next() {
		var t ScanTask
		var exit sql.NullInt64
		var started, finished sql.NullString
		if err := rows.Scan(&t.ID, &t.Tool, &t.Category, &t.Status, &t.Image, &exit, &t.FindingCount, &t.Error, &started, &finished, &t.Attempt); err != nil {
			return nil, err
		}
		if exit.Valid {
			v := int(exit.Int64)
			t.ExitCode = &v
		}
		t.StartedAt, t.FinishedAt = parseTime(started), parseTime(finished)
		out = append(out, t)
	}
	return out, rows.Err()
}

// HasActiveScan はプロジェクトに queued か running のスキャンがあるかを返す。
func (s *Store) HasActiveScan(ctx context.Context, projectID int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_runs WHERE project_id = ? AND status IN (?, ?)`,
		projectID, StatusQueued, StatusRunning).Scan(&n)
	return n > 0, err
}

// ScanRetention は、プロジェクトごとに残すスキャンの数（Issue #115。2026-11-13 に利用者と合意）。
const ScanRetention = 20

// PruneScanRuns は、プロジェクトの新しい keep 件より古いスキャンを消し、消したスキャンの ID を古い順に返す（Issue #115）。
// 待機中・実行中のスキャンと、except（いま終わったスキャン）は消さない。
// 検出結果、ツールごとの結果、検出結果に付いた AI の解析と判定は、外部キーの CASCADE で一緒に消える。
// ステータスなどの管理情報（finding_tracks）は識別子ごとに持っているので消えない。生出力のファイルは呼び出し側が消す。
func (s *Store) PruneScanRuns(ctx context.Context, projectID int64, keep int, except int64) ([]int64, error) {
	if keep < 1 {
		return nil, errors.New("keep は 1 以上にしてください")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	victims, err := pruneTargets(ctx, tx, projectID, keep, except)
	if err != nil {
		return nil, err
	}
	slices.Reverse(victims)
	for _, id := range victims {
		if _, err := tx.ExecContext(ctx, `DELETE FROM scan_runs WHERE id = ?`, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return victims, nil
}

// pruneTargets は、PruneScanRuns で消すスキャンの ID を新しい順に返す。
func pruneTargets(ctx context.Context, tx *sql.Tx, projectID int64, keep int, except int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, status FROM scan_runs WHERE project_id = ? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var victims []int64
	n := 0
	for rows.Next() {
		var id int64
		var status string
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		n++
		if n <= keep || id == except || status == StatusQueued || status == StatusRunning {
			continue
		}
		victims = append(victims, id)
	}
	return victims, rows.Err()
}

// NextQueuedScan は最も古い queued のスキャンIDを返す。無ければ 0。
func (s *Store) NextQueuedScan(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM scan_runs WHERE status = ? ORDER BY id LIMIT 1`, StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// StartScanRun はスキャンを running にする。再実行のときは、最初の開始時刻を残す。
func (s *Store) StartScanRun(ctx context.Context, id int64) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE scan_runs SET status = ?, started_at = COALESCE(started_at, ?), updated_at = ? WHERE id = ?`, StatusRunning, now, now, id)
	return err
}

// RetryScanRun は、終わったスキャンの失敗したタスクを queued に戻し、スキャンも queued に戻す（Issue #54）。
// 成功したタスクとその検出結果には触れない。戻したタスクの数を返す。失敗したタスクが無ければ ErrNothingToRetry。
//
// 失敗したツールの検出結果が残っていれば消す（保存の直後に中断されたとき）。検出結果に付いた AI 解析と判定も一緒に消える。
// ステータスなどの管理情報（finding_tracks）は識別子ごとに持っているので消えず、再実行で同じ検出が出れば引き継ぐ。
func (s *Store) RetryScanRun(ctx context.Context, id int64) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM scan_runs WHERE id = ?`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if status != StatusPartial && status != StatusFailed {
		return 0, ErrNothingToRetry
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE scan_run_id = ?
		AND tool IN (SELECT tool FROM scan_tasks WHERE scan_run_id = ? AND status = ?)`, id, id, StatusFailed); err != nil {
		return 0, err
	}
	now := s.ts()
	res, err := tx.ExecContext(ctx, `UPDATE scan_tasks SET status = ?, attempt = attempt + 1, exit_code = NULL, finding_count = 0, error = '',
		started_at = NULL, finished_at = NULL, updated_at = ? WHERE scan_run_id = ? AND status = ?`, StatusQueued, now, id, StatusFailed)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNothingToRetry
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scan_runs SET status = ?, error = '', finished_at = NULL, updated_at = ? WHERE id = ?`, StatusQueued, now, id); err != nil {
		return 0, err
	}
	return int(n), tx.Commit()
}

// SetScanRunIntel は、スキャンで使う EPSS・KEV のデータと閾値を記録する（Issue #52）。
func (s *Store) SetScanRunIntel(ctx context.Context, id int64, epssDate, kevVersion string, threshold float64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scan_runs SET epss_date = ?, kev_version = ?, epss_threshold = ?, updated_at = ? WHERE id = ?`,
		epssDate, kevVersion, threshold, s.ts(), id)
	return err
}

// FinishScanRun はスキャンの最終状態を記録する。
func (s *Store) FinishScanRun(ctx context.Context, id int64, status, errMsg string) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE scan_runs SET status = ?, error = ?, finished_at = ?, updated_at = ? WHERE id = ?`, status, errMsg, now, now, id)
	return err
}

// StartScanTask はタスクを running にする。
func (s *Store) StartScanTask(ctx context.Context, id int64) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE scan_tasks SET status = ?, started_at = ?, updated_at = ? WHERE id = ?`, StatusRunning, now, now, id)
	return err
}

// FinishScanTask はタスクの結果を記録する。
func (s *Store) FinishScanTask(ctx context.Context, id int64, status string, exitCode *int, findingCount int, errMsg string) error {
	now := s.ts()
	var exit sql.NullInt64
	if exitCode != nil {
		exit = sql.NullInt64{Int64: int64(*exitCode), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE scan_tasks SET status = ?, exit_code = ?, finding_count = ?, error = ?, finished_at = ?, updated_at = ? WHERE id = ?`,
		status, exit, findingCount, errMsg, now, now, id)
	return err
}

// FailQueuedTasks は、スキャンのうち待機中のタスクを、理由 msg を付けて失敗にする（Issue #248）。
// ツールを動かす前にスキャンを失敗にしたとき（条件に合うファイルを用意できなかったときなど）に呼ぶ。
// 失敗にしておけば、あとで再実行（RetryScanRun）で待機中に戻せる。失敗にしたタスクの数を返す。
func (s *Store) FailQueuedTasks(ctx context.Context, runID int64, msg string) (int64, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE scan_tasks SET status = ?, error = ?, finished_at = ?, updated_at = ?
		WHERE scan_run_id = ? AND status = ?`, StatusFailed, msg, now, now, runID, StatusQueued)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FailInterruptedScans は起動時に、前回の実行中に止まったスキャンを failed にする。
func (s *Store) FailInterruptedScans(ctx context.Context) (int64, error) {
	now := s.ts()
	if _, err := s.db.ExecContext(ctx, `UPDATE scan_tasks SET status = ?, error = ?, finished_at = ?, updated_at = ?
		WHERE status IN (?, ?) AND scan_run_id IN (SELECT id FROM scan_runs WHERE status = ?)`,
		StatusFailed, "中断", now, now, StatusQueued, StatusRunning, StatusRunning); err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scan_runs SET status = ?, error = ?, finished_at = ?, updated_at = ? WHERE status = ?`,
		StatusFailed, "中断（アプリの再起動）", now, now, StatusRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
