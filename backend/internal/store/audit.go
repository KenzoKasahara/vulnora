package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// 監査ログ（要件定義書「監査ログ」。画面で見せるのは Issue #332）。

// AuditLog は監査ログの1件。
type AuditLog struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"createdAt"`
	Action     string    `json:"action"`
	TargetType string    `json:"targetType"`
	// TargetID は対象の番号。対象が設定などで番号を持たないときは 0。
	TargetID int64  `json:"targetId"`
	Detail   string `json:"detail"`
	// UserID は操作した利用者の番号。利用者によらない操作（期限切れの処理、CLI での鍵の入れ替えなど）では nil。
	UserID *int64 `json:"userId"`
	// Username は操作した利用者のメールアドレス。利用者を消したときと、UserID が nil のときは nil。
	Username *string `json:"username"`
}

// AuditFilter は監査ログの絞り込み。空の項目では絞らない。
type AuditFilter struct {
	// From 以上、To 未満の時刻のものに絞る。
	From, To *time.Time
	// ActionPrefix は、操作の名前の先頭（"auth." など）。完全な名前を渡せば、その操作だけになる。
	ActionPrefix string
	UserID       int64
}

// auditTargetOrg は、対象の種類ごとに、対象の組織を引く SQL。プレースホルダは対象の番号の1つだけ。
// ここに無い種類（settings、prompt など、組織を持たないもの）は、操作した人がいなければ組織を NULL にする。
//
//nolint:gosec // G101: キーの api_token は対象の種類の名前で、資格情報ではない
var auditTargetOrg = map[string]string{
	"user":          `(SELECT organization_id FROM users WHERE id = ?)`,
	"api_token":     `(SELECT u.organization_id FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ?)`,
	"project":       `(SELECT organization_id FROM projects WHERE id = ?)`,
	"scan_run":      `(SELECT p.organization_id FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE r.id = ?)`,
	"finding":       `(SELECT p.organization_id FROM findings f JOIN projects p ON p.id = f.project_id WHERE f.id = ?)`,
	"finding_track": `(SELECT p.organization_id FROM finding_tracks t JOIN projects p ON p.id = t.project_id WHERE t.id = ?)`,
	"document":      `(SELECT p.organization_id FROM documents d JOIN projects p ON p.id = d.project_id WHERE d.id = ?)`,
	"upload":        `(SELECT p.organization_id FROM uploads u JOIN projects p ON p.id = u.project_id WHERE u.id = ?)`,
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// AddAuditLog は監査ログを1件残す。detail にシークレットや顧客コードを入れないこと。
// 誰の操作かは ctx（WithActor）から取る。組織は、操作した人の組織、無ければ対象の組織にする（Issue #332）。
func (s *Store) AddAuditLog(ctx context.Context, action, targetType string, targetID int64, detail string) error {
	return addAuditLog(ctx, s.db, s.ts(), action, targetType, targetID, detail, actorID(ctx))
}

func addAuditLog(ctx context.Context, ex execer, now, action, targetType string, targetID int64, detail string, actor sql.NullInt64) error {
	org := `(SELECT organization_id FROM users WHERE id = ?)`
	args := []any{action, targetType, targetID, detail, actor, actor}
	if q, ok := auditTargetOrg[targetType]; ok {
		org = `COALESCE(` + org + `, ` + q + `)`
		args = append(args, targetID)
	}
	args = append(args, now, now)
	_, err := ex.ExecContext(ctx, `INSERT INTO audit_logs (action, target_type, target_id, detail, user_id, organization_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, `+org+`, ?, ?)`, args...)
	return err
}

// ListAuditLogs は、組織 organizationID の監査ログを新しい順に返す（Issue #332）。
// 組織の決まらない行（organization_id が NULL）も返す。①②は組織が1つだけのため。③では見せ方を決め直す。
// 利用者の名前は、同じ組織のいまの利用者からだけ引く。消した利用者は Username が nil になる。
func (s *Store) ListAuditLogs(ctx context.Context, organizationID int64, f AuditFilter, offset, limit int) ([]AuditLog, int, error) {
	where := []string{"(a.organization_id = ? OR a.organization_id IS NULL)"}
	args := []any{organizationID}
	if f.From != nil {
		where = append(where, "CAST(a.created_at AS timestamptz) >= CAST(? AS timestamptz)")
		args = append(args, f.From.UTC().Format(time.RFC3339Nano))
	}
	if f.To != nil {
		where = append(where, "CAST(a.created_at AS timestamptz) < CAST(? AS timestamptz)")
		args = append(args, f.To.UTC().Format(time.RFC3339Nano))
	}
	if f.ActionPrefix != "" {
		// LIKE は使わない（"_" が任意の1文字に当たるため）。
		where = append(where, "starts_with(a.action, ?)")
		args = append(args, f.ActionPrefix)
	}
	if f.UserID > 0 {
		where = append(where, "a.user_id = ?")
		args = append(args, f.UserID)
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs a WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	//nolint:gosec // G202: cond は上で組み立てた固定の条件式だけで、値はプレースホルダで渡す
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.created_at, a.action, a.target_type, a.target_id, a.detail, a.user_id, u.username
		FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id AND u.organization_id = ?
		WHERE `+cond+` ORDER BY a.id DESC LIMIT ? OFFSET ?`,
		append(append([]any{organizationID}, args...), limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var a AuditLog
		var created string
		var target, user sql.NullInt64
		var name sql.NullString
		if err := rows.Scan(&a.ID, &created, &a.Action, &a.TargetType, &target, &a.Detail, &user, &name); err != nil {
			return nil, 0, err
		}
		a.CreatedAt = mustTime(created)
		a.TargetID = target.Int64
		if user.Valid {
			a.UserID = &user.Int64
		}
		if name.Valid {
			a.Username = &name.String
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}
