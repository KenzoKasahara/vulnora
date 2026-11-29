package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// 検出結果のステータス（Issue #15）。
const (
	TrackOpen          = "open"           // 未対応
	TrackInProgress    = "in_progress"    // 対応中
	TrackFixed         = "fixed"          // 修正済み
	TrackAccepted      = "accepted"       // 例外（リスク受容）
	TrackFalsePositive = "false_positive" // 誤検出
)

// TrackStatuses は受け付けるステータス。
var TrackStatuses = map[string]bool{
	TrackOpen: true, TrackInProgress: true, TrackFixed: true, TrackAccepted: true, TrackFalsePositive: true,
}

// 変更履歴の操作者。
const (
	ActorUser   = "user"   // 利用者の操作
	ActorSystem = "system" // 例外の期限切れなど、アプリが規則で行った変更。AI の出力で変更することはない
)

// 入力の上限（文字数）。
const (
	MaxTrackReasonLen = 2000
	MaxTrackNoteLen   = 10000
)

// DateLayout は期限の日付の形式。
const DateLayout = "2006-01-02"

// Track は「同じ検出」ごとの管理情報。再スキャンしても引き継ぐ。
type Track struct {
	ID           int64  `json:"id"`
	Status       string `json:"status"`
	StatusReason string `json:"statusReason"`
	// ExceptionExpiresOn は例外の有効期限（この日まで有効）。無ければ空。
	ExceptionExpiresOn string `json:"exceptionExpiresOn"`
	// PriorityOverride は利用者が上書きした優先度。無ければ nil で、ツールの判定を使う。
	PriorityOverride *int      `json:"priorityOverride"`
	PriorityReason   string    `json:"priorityReason"`
	Note             string    `json:"note"`
	DueOn            string    `json:"dueOn"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// trackColumns は finding_tracks を t としたときの列。LEFT JOIN で NULL になりうる。
const trackColumns = `t.id, t.status, t.status_reason, t.exception_expires_on, t.priority_override, t.priority_reason, t.note, t.due_on, t.updated_at`

type trackRow struct {
	id                                             sql.NullInt64
	status, reason, expires, prioReason, note, due sql.NullString
	prio                                           sql.NullInt64
	updated                                        sql.NullString
}

func (r *trackRow) dest() []any {
	return []any{&r.id, &r.status, &r.reason, &r.expires, &r.prio, &r.prioReason, &r.note, &r.due, &r.updated}
}

func (r *trackRow) track() *Track {
	if !r.id.Valid {
		return nil
	}
	t := &Track{
		ID: r.id.Int64, Status: r.status.String, StatusReason: r.reason.String, ExceptionExpiresOn: r.expires.String,
		PriorityOverride: intPtr(r.prio), PriorityReason: r.prioReason.String, Note: r.note.String, DueOn: r.due.String,
	}
	if r.updated.Valid {
		t.UpdatedAt = mustTime(r.updated.String)
	}
	return t
}

// TrackInput は利用者が保存する管理情報。全項目を送り、送らなかった項目は空として扱う。
type TrackInput struct {
	Status             string `json:"status"`
	StatusReason       string `json:"statusReason"`
	ExceptionExpiresOn string `json:"exceptionExpiresOn"`
	PriorityOverride   *int   `json:"priorityOverride"`
	PriorityReason     string `json:"priorityReason"`
	Note               string `json:"note"`
	DueOn              string `json:"dueOn"`
}

// TrackInputError は利用者に見せてよい検証エラー。
type TrackInputError struct{ Msg string }

func (e *TrackInputError) Error() string { return e.Msg }

// ErrNotTracked は検出結果に管理情報が無い（Issue #15 より前のスキャン）ことを表す。
var ErrNotTracked = errors.New("このスキャンの検出結果にはステータスを付けられません。再スキャンすると付けられます")

// ValidateTrackInput は cur から in への変更を検証し、問題があれば利用者向けの理由を返す。today は YYYY-MM-DD。
//
// 状態遷移の規則:
//   - どのステータスからどのステータスへも、利用者は変えられる（1人で使うため、承認の流れは持たない）
//   - 例外（accepted）と誤検出（false_positive）は理由が必須
//   - 例外の有効期限は例外のときだけ設定でき、新しく設定・変更する日付は今日以降
//   - 優先度を上書きする（または上書きの値を変える）ときは理由が必須
func ValidateTrackInput(cur Track, in TrackInput, today string) string {
	if !TrackStatuses[in.Status] {
		return "status が不正です"
	}
	for _, f := range []struct {
		name, v string
		max     int
	}{
		{"理由", in.StatusReason, MaxTrackReasonLen},
		{"優先度を変えた理由", in.PriorityReason, MaxTrackReasonLen},
		{"メモ", in.Note, MaxTrackNoteLen},
	} {
		if !utf8.ValidString(f.v) || strings.ContainsRune(f.v, 0) {
			return f.name + "に使えない文字が含まれています"
		}
		if utf8.RuneCountInString(f.v) > f.max {
			return f.name + "は" + strconv.Itoa(f.max) + "文字以内にしてください"
		}
	}
	if (in.Status == TrackAccepted || in.Status == TrackFalsePositive) && strings.TrimSpace(in.StatusReason) == "" {
		return "例外と誤検出には理由が必要です"
	}
	if in.ExceptionExpiresOn != "" {
		if !validDate(in.ExceptionExpiresOn) {
			return "例外の有効期限は YYYY-MM-DD の形式にしてください"
		}
		if in.Status != TrackAccepted {
			return "例外の有効期限は、ステータスが例外のときだけ設定できます"
		}
		if in.ExceptionExpiresOn != cur.ExceptionExpiresOn && in.ExceptionExpiresOn < today {
			return "例外の有効期限に過去の日付は指定できません"
		}
	}
	if in.DueOn != "" && !validDate(in.DueOn) {
		return "対応期限は YYYY-MM-DD の形式にしてください"
	}
	if p := in.PriorityOverride; p != nil {
		if !ValidPriority(*p) {
			return "優先度は 0〜3（P0〜P3）です"
		}
		if (cur.PriorityOverride == nil || *cur.PriorityOverride != *p) && strings.TrimSpace(in.PriorityReason) == "" {
			return "優先度を変えるときは理由が必要です"
		}
	}
	return ""
}

func validDate(s string) bool {
	t, err := time.Parse(DateLayout, s)
	return err == nil && t.Format(DateLayout) == s
}

// today は利用者の PC のタイムゾーンでの今日（YYYY-MM-DD）。期限は利用者の暦で判定する。
func (s *Store) today() string { return s.now().Local().Format(DateLayout) }

// GetTrack は管理情報を返す。
func (s *Store) GetTrack(ctx context.Context, id int64) (Track, error) {
	var r trackRow
	err := s.db.QueryRowContext(ctx, `SELECT `+trackColumns+` FROM finding_tracks t WHERE t.id = ?`, id).Scan(r.dest()...)
	if errors.Is(err, sql.ErrNoRows) {
		return Track{}, ErrNotFound
	}
	if err != nil {
		return Track{}, err
	}
	return *r.track(), nil
}

// trackEvent は変更履歴1件分の差分。
type trackEvent struct{ field, oldV, newV, reason string }

func prioString(p *int) string {
	if p == nil {
		return ""
	}
	return PriorityLabel(*p)
}

// diffTrack は cur から in への変更を履歴の形にする。
func diffTrack(cur Track, in TrackInput) []trackEvent {
	var ev []trackEvent
	if cur.Status != in.Status || cur.StatusReason != in.StatusReason {
		ev = append(ev, trackEvent{"status", cur.Status, in.Status, in.StatusReason})
	}
	if prioString(cur.PriorityOverride) != prioString(in.PriorityOverride) ||
		(in.PriorityOverride != nil && cur.PriorityReason != in.PriorityReason) {
		ev = append(ev, trackEvent{"priority", prioString(cur.PriorityOverride), prioString(in.PriorityOverride), in.PriorityReason})
	}
	if cur.ExceptionExpiresOn != in.ExceptionExpiresOn {
		ev = append(ev, trackEvent{"exception_expires_on", cur.ExceptionExpiresOn, in.ExceptionExpiresOn, ""})
	}
	if cur.DueOn != in.DueOn {
		ev = append(ev, trackEvent{"due_on", cur.DueOn, in.DueOn, ""})
	}
	if cur.Note != in.Note {
		ev = append(ev, trackEvent{"note", cur.Note, in.Note, ""})
	}
	return ev
}

func nullString(v string) sql.NullString {
	return sql.NullString{String: v, Valid: v != ""}
}

// UpdateTrack は管理情報を検証して保存し、変わった項目を変更履歴に残す。変わった項目の名前を返す。
// 検証エラーは *TrackInputError。
func (s *Store) UpdateTrack(ctx context.Context, id int64, in TrackInput) (Track, []string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Track{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var r trackRow
	var projectID int64
	err = tx.QueryRowContext(ctx, `SELECT `+trackColumns+`, t.project_id FROM finding_tracks t WHERE t.id = ?`, id).
		Scan(append(r.dest(), &projectID)...)
	if errors.Is(err, sql.ErrNoRows) {
		return Track{}, nil, ErrNotFound
	}
	if err != nil {
		return Track{}, nil, err
	}
	cur := *r.track()
	if msg := ValidateTrackInput(cur, in, s.today()); msg != "" {
		return Track{}, nil, &TrackInputError{Msg: msg}
	}
	if in.PriorityOverride == nil {
		in.PriorityReason = ""
	}
	events := diffTrack(cur, in)
	if len(events) == 0 {
		return cur, nil, nil
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx, `UPDATE finding_tracks SET status = ?, status_reason = ?, exception_expires_on = ?,
		priority_override = ?, priority_reason = ?, note = ?, due_on = ?, updated_at = ? WHERE id = ?`,
		in.Status, in.StatusReason, nullString(in.ExceptionExpiresOn), nullInt(in.PriorityOverride), in.PriorityReason,
		in.Note, nullString(in.DueOn), now, id); err != nil {
		return Track{}, nil, err
	}
	fields := make([]string, 0, len(events))
	for _, e := range events {
		if err := insertEvent(ctx, tx, id, projectID, e, ActorUser, now); err != nil {
			return Track{}, nil, err
		}
		fields = append(fields, e.field)
	}
	if err := tx.Commit(); err != nil {
		return Track{}, nil, err
	}
	t, err := s.GetTrack(ctx, id)
	return t, fields, err
}

func insertEvent(ctx context.Context, tx *sql.Tx, trackID, projectID int64, e trackEvent, actor, now string) error {
	// 利用者の操作なら、誰の操作かも残す（ctx の WithActor）。システムの操作（例外の期限切れ）では NULL。
	userID := sql.NullInt64{}
	if actor == ActorUser {
		userID = actorID(ctx)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO finding_events (track_id, project_id, field, old_value, new_value, reason, actor, user_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, trackID, projectID, e.field, e.oldV, e.newV, e.reason, actor, userID, now, now)
	return err
}

// ExpireExceptions は有効期限を過ぎた例外を未対応に戻し、変更履歴と監査ログに残す。戻した件数を返す。
func (s *Store) ExpireExceptions(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	list, err := expiredExceptions(ctx, tx, s.today())
	if err != nil {
		return 0, err
	}
	if len(list) == 0 {
		return 0, nil
	}
	now := s.ts()
	for _, e := range list {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_tracks SET status = ?, status_reason = '', exception_expires_on = NULL, updated_at = ?
			WHERE id = ?`, TrackOpen, now, e.id); err != nil {
			return 0, err
		}
		ev := trackEvent{"status", TrackAccepted, TrackOpen, "例外の有効期限（" + e.on + "）が過ぎたため未対応に戻した"}
		if err := insertEvent(ctx, tx, e.id, e.projectID, ev, ActorSystem, now); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (action, target_type, target_id, detail, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, "finding.exception_expired", "finding_track", e.id, "expiresOn="+e.on, now, now); err != nil {
			return 0, err
		}
	}
	return len(list), tx.Commit()
}

type expiredException struct {
	id, projectID int64
	on            string
}

// expiredExceptions は有効期限（today より前）を過ぎた例外を返す。
func expiredExceptions(ctx context.Context, tx *sql.Tx, today string) ([]expiredException, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, project_id, exception_expires_on FROM finding_tracks
		WHERE status = ? AND exception_expires_on IS NOT NULL AND exception_expires_on < ?`, TrackAccepted, today)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []expiredException
	for rows.Next() {
		var e expiredException
		if err := rows.Scan(&e.id, &e.projectID, &e.on); err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

// FindingEvent は管理情報の変更履歴1件。
type FindingEvent struct {
	ID       int64  `json:"id"`
	Field    string `json:"field"`
	OldValue string `json:"oldValue"`
	NewValue string `json:"newValue"`
	Reason   string `json:"reason"`
	Actor    string `json:"actor"`
	// UserID は操作した利用者。ログインの導入より前の操作と、システムの操作では nil。
	UserID *int64 `json:"userId"`
	// Username は操作した利用者の名前。利用者を消したあとは空（画面は「削除済みの利用者」と表示する）。
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"createdAt"`
}

// ListFindingEvents は変更履歴を新しい順に最大 limit 件返す。
func (s *Store) ListFindingEvents(ctx context.Context, trackID int64, limit int) ([]FindingEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT e.id, e.field, e.old_value, e.new_value, e.reason, e.actor, e.user_id, COALESCE(u.username, ''), e.created_at
		FROM finding_events e LEFT JOIN users u ON u.id = e.user_id
		WHERE e.track_id = ? ORDER BY e.id DESC LIMIT ?`, trackID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingEvent{}
	for rows.Next() {
		var e FindingEvent
		var created string
		var userID sql.NullInt64
		if err := rows.Scan(&e.ID, &e.Field, &e.OldValue, &e.NewValue, &e.Reason, &e.Actor, &userID, &e.Username, &created); err != nil {
			return nil, err
		}
		if userID.Valid {
			e.UserID = &userID.Int64
		}
		e.CreatedAt = mustTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PreviousScanRun は同じプロジェクトで runID より前に終わったスキャン（成功または一部失敗）の ID を返す。無ければ 0。
func (s *Store) PreviousScanRun(ctx context.Context, runID int64) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT p.id FROM scan_runs p JOIN scan_runs c ON c.id = ?
		WHERE p.project_id = c.project_id AND p.id < c.id AND p.status IN (?, ?) ORDER BY p.id DESC LIMIT 1`,
		runID, StatusSucceeded, StatusPartial).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// CountNewFindings は runID の検出結果のうち、前回のスキャン（prevRunID）に無かったもの（newFindingCond）の件数を返す。
func (s *Store) CountNewFindings(ctx context.Context, runID, prevRunID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings f WHERE f.scan_run_id = ? AND `+newFindingCond,
		append([]any{runID}, newFindingArgs(prevRunID)...)...).Scan(&n)
	return n, err
}

// missingBaseCond は、前回のスキャン（1つ目）の検出結果 f のうち、今回（2つ目）に同じ識別子が無いものを表す SQL の条件式。
// 同じ識別子が前回のスキャンに複数あるときは、ID の最も小さい1件にまとめる。
// まとめる条件は「同じ識別子で ID の小さい行が無い」と書く。「ID が最小の ID と等しい」（相関サブクエリの MIN）と書くと、
// PostgreSQL が残る行を1行と見積もり、対応状況の表を行ごとに読む計画になって遅くなる（Issue #253）。
const missingBaseCond = `f.scan_run_id = ? AND f.fingerprint <> ''
	AND NOT EXISTS (SELECT 1 FROM findings c WHERE c.scan_run_id = ? AND c.fingerprint = f.fingerprint)
	AND NOT EXISTS (SELECT 1 FROM findings d WHERE d.scan_run_id = f.scan_run_id AND d.fingerprint = f.fingerprint AND d.id < f.id)`

// missingCond は MissingFindings の条件式。引数は missingArgs。
const missingCond = missingBaseCond + `
	AND f.tool IN (SELECT tool FROM scan_tasks WHERE scan_run_id = ? AND status = ?)
	AND ` + inRunScopeCond

func missingArgs(runID, prevRunID int64) []any {
	return []any{prevRunID, runID, runID, StatusSucceeded, runID}
}

// MissingFindings は前回のスキャン（prevRunID）にあって runID に無い検出結果を返す。
// runID で失敗したツールと、runID で動かさなかったツールの検出結果は、消えたのか調べられなかったのか区別できないため含めない。
// runID の条件の外にあるファイルの検出結果も、調べていないので含めない（Issue #248。件数は OutOfScopeCount）。
func (s *Store) MissingFindings(ctx context.Context, runID, prevRunID int64, offset, limit int) ([]Finding, int, error) {
	args := missingArgs(runID, prevRunID)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+findingFrom+` WHERE `+missingCond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingColumns+` FROM `+findingFrom+` WHERE `+missingCond+`
		ORDER BY `+effectivePriority+`, f.category, f.file_path, f.start_line, f.id LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		x, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// OutOfScopeCount は、前回のスキャン（prevRunID）にあって runID に無い検出結果のうち、runID の条件の外にあるため
// 比べなかったものの件数を返す（Issue #248）。runID の条件で外したツールの検出と、条件の外のファイルの検出を数える。
// ツールの検出を数えるのは、runID に条件があるときだけ（版を上げてツールの構成が変わっただけでは、条件で外したことにならないため。
// 2026-11-27 に利用者が決定）。
// 失敗したツールの検出のうち、条件の中のファイルのものは数えない（条件で外したのではなく、調べられなかったため）。
// 条件の外のファイルの検出は、ツールが失敗していても数える。重複のまとめ方は MissingFindings と同じで、MissingFindings とは重ならない。
func (s *Store) OutOfScopeCount(ctx context.Context, runID, prevRunID int64) (int, error) {
	const cond = missingBaseCond + `
		AND ((f.tool NOT IN (SELECT tool FROM scan_tasks WHERE scan_run_id = ?)
			AND EXISTS (SELECT 1 FROM scan_runs sc WHERE sc.id = ? AND sc.scope <> ''))
		OR NOT ` + inRunScopeCond + `)`
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings f WHERE `+cond, prevRunID, runID, runID, runID, runID).Scan(&n)
	return n, err
}
