package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// Finding は正規化した検出結果1件。
type Finding struct {
	ID               int64  `json:"id"`
	ScanRunID        int64  `json:"scanRunId"`
	ProjectID        int64  `json:"projectId"`
	Tool             string `json:"tool"`
	Category         string `json:"category"`
	RuleID           string `json:"ruleId"`
	Title            string `json:"title"`
	Message          string `json:"message"`
	Severity         string `json:"severity"`
	Priority         int    `json:"priority"`
	FilePath         string `json:"filePath"`
	StartLine        *int   `json:"startLine"`
	EndLine          *int   `json:"endLine"`
	PackageName      string `json:"packageName"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion"`
	CVEID            string `json:"cveId"`
	ReferenceURL     string `json:"referenceUrl"`
	// EPSS は 30日以内に悪用される確率（0〜1）。スキャンの時点のデータに無ければ nil（Issue #52）。
	EPSS *float64 `json:"epss"`
	// KEV は、スキャンの時点で CISA の KEV（悪用が確認された脆弱性）に載っていれば true。
	KEV bool `json:"kev"`
	// PriorityBoost は EPSS・KEV で優先度を上げた理由（kev、epss）。上げていなければ空。Priority は上げた後の値。
	PriorityBoost string `json:"priorityBoost"`
	// AIStatus は最新の AI 解析の状態。解析していなければ空。一覧でだけ埋める。
	AIStatus string `json:"aiStatus"`
	// SuggestedPriority は構成図を考慮した判定（Issue #38）のうち、最新の成功したものの優先度。無ければ nil。一覧でだけ埋める。
	// 提案であり、Priority と EffectivePriority には影響しない。
	SuggestedPriority *int `json:"suggestedPriority"`
	// IsNew は前回のスキャンに無かった検出なら true（newFindingCond）。比べる前回が無いときは false。一覧でだけ埋める。
	IsNew bool `json:"isNew"`
	// Fingerprint は同じ検出かどうかを判定する識別子（鍵付きハッシュ）。画面には出さない。
	Fingerprint string `json:"-"`
	// EffectivePriority は利用者が上書きした優先度があればそれ、無ければ Priority。
	EffectivePriority int `json:"effectivePriority"`
	// Track はステータスなどの管理情報。fingerprint の無い（Issue #15 より前の）検出結果では nil。
	Track *Track `json:"track"`
}

// findingColumns は findings を f、finding_tracks を t として LEFT JOIN したとき（findingFrom）の列。
const findingColumns = `f.id, f.scan_run_id, f.project_id, f.tool, f.category, f.rule_id, f.title, f.message, f.severity, f.priority,
	f.file_path, f.start_line, f.end_line, f.package_name, f.installed_version, f.fixed_version, f.cve_id, f.reference_url, f.fingerprint,
	f.epss, f.kev, f.priority_boost,
	` + trackColumns

// findingFrom は検出結果と管理情報を結ぶ。fingerprint が空の検出結果は管理情報と結ばない。
const findingFrom = `findings f LEFT JOIN finding_tracks t
	ON f.fingerprint <> '' AND t.project_id = f.project_id AND t.fingerprint = f.fingerprint`

// 優先度は PriorityMin（P0、最優先）から PriorityMax（P3）まで。0 も有効な値なので、「値なし」は nil で表す（Issue #50）。
const (
	PriorityMin = 0
	PriorityMax = 3
)

// ValidPriority は p が優先度の範囲に入っているかを返す。
func ValidPriority(p int) bool { return p >= PriorityMin && p <= PriorityMax }

// PriorityLabel は優先度の表記（P0〜P3）を返す。
func PriorityLabel(p int) string { return "P" + strconv.Itoa(p) }

// effectivePriority は上書き後の優先度を表す SQL の式。
const effectivePriority = `COALESCE(t.priority_override, f.priority)`

func scanFinding(sc interface{ Scan(...any) error }, extra ...any) (Finding, error) {
	var x Finding
	var start, end sql.NullInt64
	var epss sql.NullFloat64
	var tr trackRow
	dest := []any{&x.ID, &x.ScanRunID, &x.ProjectID, &x.Tool, &x.Category, &x.RuleID, &x.Title, &x.Message, &x.Severity, &x.Priority,
		&x.FilePath, &start, &end, &x.PackageName, &x.InstalledVersion, &x.FixedVersion, &x.CVEID, &x.ReferenceURL, &x.Fingerprint,
		&epss, &x.KEV, &x.PriorityBoost}
	dest = append(dest, tr.dest()...)
	if err := sc.Scan(append(dest, extra...)...); err != nil {
		return Finding{}, err
	}
	x.StartLine, x.EndLine = intPtr(start), intPtr(end)
	if epss.Valid {
		x.EPSS = &epss.Float64
	}
	x.Track = tr.track()
	x.EffectivePriority = x.Priority
	if x.Track != nil && x.Track.PriorityOverride != nil {
		x.EffectivePriority = *x.Track.PriorityOverride
	}
	return x, nil
}

// GetFinding は検出結果を1件返す。
func (s *Store) GetFinding(ctx context.Context, id int64) (Finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM `+findingFrom+` WHERE f.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, ErrNotFound
	}
	return f, err
}

// LineRange は行の範囲（両端を含む）。
type LineRange struct{ Start, End int }

// SecretLines はスキャンの Secrets の検出のうち、filePath にあるものの行の範囲を返す。
// AI に渡すコードから、その行を伏せるために使う。
func (s *Store) SecretLines(ctx context.Context, runID int64, filePath string) ([]LineRange, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT start_line, end_line FROM findings
		WHERE scan_run_id = ? AND category = 'secrets' AND file_path = ? AND start_line IS NOT NULL`, runID, filePath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LineRange
	for rows.Next() {
		var start int
		var end sql.NullInt64
		if err := rows.Scan(&start, &end); err != nil {
			return nil, err
		}
		r := LineRange{Start: start, End: start}
		if end.Valid && int(end.Int64) > start {
			r.End = int(end.Int64)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingFilter は検出結果一覧の絞り込み条件。空の項目は絞り込まない。
// 同じ項目に複数の値を渡すと、そのいずれかに当たるものを返す（項目の間は AND。Issue #116）。
type FindingFilter struct {
	Categories []string
	Priorities []int // 上書き後の優先度で絞り込む
	Statuses   []string
	// PrevRunID は比べる前回のスキャン（PreviousScanRun）。0 なら比べず、IsNew はすべて false。
	PrevRunID int64
	// OnlyNew なら前回に無かった検出だけを返す。PrevRunID が 0 なら何も返さない。
	OnlyNew bool
	Offset  int
	Limit   int
}

// inRunScopeCond は、検出結果 f のファイルが、スキャン（プレースホルダ）の条件の中にあることを表す SQL の条件式（Issue #248）。
// 条件の正規表現は、スキャンを受け付けたときに internal/scanscope が作って scan_runs に写したもので、ファイルを選んだときと同じ。
// パスから展開先（u1/ など）を除いてから当てる。パスの無い検出結果と、条件の無いスキャンでは、いつも条件の中にある。
const inRunScopeCond = `EXISTS (SELECT 1 FROM scan_runs sr WHERE sr.id = ? AND (f.file_path = ''
	OR ((sr.scope_include_re = '' OR regexp_replace(f.file_path, '^u[0-9]+/', '') ~ sr.scope_include_re)
	AND (sr.scope_exclude_re = '' OR regexp_replace(f.file_path, '^u[0-9]+/', '') !~ sr.scope_exclude_re))))`

// newFindingCond は、検出結果 f が前回のスキャン（プレースホルダ1つ目、3つ目、4つ目）に無かったことを表す SQL の条件式。
// 前回そのツールが失敗していたら、新しく出たのか調べられなかっただけなのか区別できないため、新規にしない。
// 前回の条件の外にあったファイルの検出も、前回は調べていないので新規にしない（Issue #248）。
// fingerprint の無い（Issue #15 より前の）検出結果は比べない。比較の基準は MissingFindings と同じ。
const newFindingCond = `(f.fingerprint <> ''
	AND f.tool IN (SELECT tool FROM scan_tasks WHERE scan_run_id = ? AND status = ?)
	AND NOT EXISTS (SELECT 1 FROM findings p WHERE p.scan_run_id = ? AND p.fingerprint = f.fingerprint)
	AND ` + inRunScopeCond + `)`

func newFindingArgs(prevRunID int64) []any {
	return []any{prevRunID, StatusSucceeded, prevRunID, prevRunID}
}

// checkRunProjects は、検出結果の ProjectID が、それぞれのスキャンの行のプロジェクトと同じかを確かめる（Issue #321）。
// findings.project_id はスキャンからたどれる値の写しで、DB では食い違いを止めていない（0023 のコメント）。
func checkRunProjects(ctx context.Context, tx *sql.Tx, fs []Finding) error {
	runProject := map[int64]int64{}
	for _, f := range fs {
		want, ok := runProject[f.ScanRunID]
		if !ok {
			err := tx.QueryRowContext(ctx, `SELECT project_id FROM scan_runs WHERE id = ?`, f.ScanRunID).Scan(&want)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			runProject[f.ScanRunID] = want
		}
		if f.ProjectID != want {
			return ErrProjectMismatch
		}
	}
	return nil
}

// InsertFindings は検出結果をまとめて保存する。fingerprint のある検出結果には、管理情報が無ければ未対応で作る。
// 既にあれば（前回までのスキャンで同じ検出があれば）そのまま使い、ステータスなどを引き継ぐ。
// ProjectID がスキャンのプロジェクトと違えば ErrProjectMismatch、スキャンが無ければ ErrNotFound で、何も保存しない（Issue #321）。
func (s *Store) InsertFindings(ctx context.Context, fs []Finding) error {
	if len(fs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := checkRunProjects(ctx, tx, fs); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO findings
		(scan_run_id, project_id, tool, category, rule_id, title, message, severity, priority, file_path, start_line, end_line,
		 package_name, installed_version, fixed_version, cve_id, reference_url, fingerprint, epss, kev, priority_boost, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	trackStmt, err := tx.PrepareContext(ctx, `INSERT INTO finding_tracks (project_id, fingerprint, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (project_id, fingerprint) DO NOTHING`)
	if err != nil {
		return err
	}
	defer trackStmt.Close()
	now := s.ts()
	for _, f := range fs {
		if _, err := stmt.ExecContext(ctx, f.ScanRunID, f.ProjectID, f.Tool, f.Category, f.RuleID, f.Title, f.Message, f.Severity, f.Priority,
			f.FilePath, nullInt(f.StartLine), nullInt(f.EndLine), f.PackageName, f.InstalledVersion, f.FixedVersion, f.CVEID, f.ReferenceURL,
			f.Fingerprint, nullFloat(f.EPSS), f.KEV, f.PriorityBoost, now, now); err != nil {
			return err
		}
		if f.Fingerprint == "" {
			continue
		}
		if _, err := trackStmt.ExecContext(ctx, f.ProjectID, f.Fingerprint, TrackOpen, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// placeholders は、n 個のプレースホルダをカンマでつないだもの（"?, ?, ?"）。値は SQL に入れない。
func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

func appendAll[T any](args []any, vs []T) []any {
	for _, v := range vs {
		args = append(args, v)
	}
	return args
}

// ListFindings は検出結果を優先度（上書き後）の高い順に返す。
func (s *Store) ListFindings(ctx context.Context, runID int64, f FindingFilter) ([]Finding, int, error) {
	where := []string{"f.scan_run_id = ?"}
	args := []any{runID}
	if len(f.Categories) > 0 {
		where = append(where, "f.category IN ("+placeholders(len(f.Categories))+")")
		args = appendAll(args, f.Categories)
	}
	if len(f.Priorities) > 0 {
		where = append(where, effectivePriority+" IN ("+placeholders(len(f.Priorities))+")")
		args = appendAll(args, f.Priorities)
	}
	if len(f.Statuses) > 0 {
		// 管理情報の無い（Issue #15 より前の）検出結果は未対応として扱う。
		where = append(where, "COALESCE(t.status, '"+TrackOpen+"') IN ("+placeholders(len(f.Statuses))+")")
		args = appendAll(args, f.Statuses)
	}
	if f.OnlyNew {
		if f.PrevRunID == 0 {
			return []Finding{}, 0, nil
		}
		where = append(where, newFindingCond)
		args = append(args, newFindingArgs(f.PrevRunID)...)
	}
	// 新規の印。比べる前回が無ければ常に 0。
	isNew, isNewArgs := "0", []any(nil)
	if f.PrevRunID != 0 {
		isNew, isNewArgs = "CASE WHEN "+newFindingCond+" THEN 1 ELSE 0 END", newFindingArgs(f.PrevRunID)
	}
	// where には固定の条件式だけを入れ、値はすべてプレースホルダで渡す。
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+findingFrom+` WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// プレースホルダの順: 新規の印、絞り込みの条件、LIMIT と OFFSET。
	selectArgs := make([]any, 0, len(isNewArgs)+len(args)+2)
	selectArgs = append(selectArgs, isNewArgs...)
	selectArgs = append(selectArgs, args...)
	selectArgs = append(selectArgs, f.Limit, f.Offset)
	//nolint:gosec // G202: cond と isNew は固定の条件式だけで、値はプレースホルダで渡す（上のコメント）
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingColumns+`,
		  COALESCE((SELECT a.status FROM ai_analyses a WHERE a.finding_id = f.id ORDER BY a.id DESC LIMIT 1), ''),
		  (SELECT j.priority FROM priority_judgements j WHERE j.finding_id = f.id AND j.status = 'succeeded' ORDER BY j.id DESC LIMIT 1),
		  `+isNew+`
		FROM `+findingFrom+` WHERE `+cond+`
		ORDER BY `+effectivePriority+`,
		  CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END,
		  f.category, f.file_path, f.start_line, f.id
		LIMIT ? OFFSET ?`, selectArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var aiStatus string
		var isNew bool
		var suggested sql.NullInt64
		x, err := scanFinding(rows, &aiStatus, &suggested, &isNew)
		if err != nil {
			return nil, 0, err
		}
		x.AIStatus, x.SuggestedPriority, x.IsNew = aiStatus, intPtr(suggested), isNew
		out = append(out, x)
	}
	return out, total, rows.Err()
}

func (s *Store) countFindings(ctx context.Context, runID int64) (Counts, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+effectivePriority+`, COUNT(*) FROM `+findingFrom+` WHERE f.scan_run_id = ? GROUP BY 1`, runID)
	if err != nil {
		return Counts{}, err
	}
	defer rows.Close()
	var c Counts
	for rows.Next() {
		var p, n int
		if err := rows.Scan(&p, &n); err != nil {
			return Counts{}, err
		}
		switch p {
		case 0:
			c.P0 = n
		case 1:
			c.P1 = n
		case 2:
			c.P2 = n
		default:
			c.P3 += n
		}
		c.Total += n
	}
	return c, rows.Err()
}

func nullFloat(p *float64) sql.NullFloat64 {
	if p == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *p, Valid: true}
}

func nullInt(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}

func intPtr(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	i := int(v.Int64)
	return &i
}
