package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ロール（要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
	RoleViewer = "viewer"
)

// DefaultOrganizationID は、マイグレーションで作る既定の組織。①②では組織はこの1つだけ。
const DefaultOrganizationID int64 = 1

// MaxAPITokens は、利用者1人が持てる API トークンの数。
const MaxAPITokens = 20

var (
	// ErrUsersExist は、最初のアカウントを作ろうとしたときに、すでに利用者がいることを表す。
	ErrUsersExist = errors.New("すでにアカウントがあります")
	// ErrUsernameTaken は、ログインの ID（メールアドレス）がすでに使われていることを表す。
	ErrUsernameTaken = errors.New("このメールアドレスは使われています")
	// ErrTooManyTokens は、API トークンが上限に達していることを表す。
	ErrTooManyTokens = errors.New("API トークンの数が上限に達しています")
)

// User は利用者。PasswordHash は API の応答に出さない。
type User struct {
	ID                 int64  `json:"id"`
	OrganizationID     int64  `json:"organizationId"`
	Username           string `json:"username"`
	PasswordHash       string `json:"-"`
	Role               string `json:"role"`
	Disabled           bool   `json:"disabled"`
	MustChangePassword bool   `json:"mustChangePassword"`
	// TOTPEnabled は、多要素認証（TOTP）を有効にしていれば true（Issue #81）。
	TOTPEnabled bool `json:"totpEnabled"`
	// TOTPSecret は、暗号化した TOTP のキー。登録を始めていなければ空。API の応答に出さない。
	TOTPSecret string `json:"-"`
	// TOTPLastStep は、最後に受け付けたコードの時間の区切り。
	TOTPLastStep int64     `json:"-"`
	CreatedAt    time.Time `json:"createdAt"`
}

// Session はログイン中のセッション。
type Session struct {
	ID         int64
	UserID     int64
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// APIToken は CLI などから使う、利用者ごとのトークン。値そのものは保存しない。
type APIToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"-"`
	Name       string     `json:"name"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	ExpiresAt  *time.Time `json:"expiresAt"`
	CreatedAt  time.Time  `json:"createdAt"`
}

type actorKey struct{}

// WithActor は、操作している利用者を ctx に入れる。監査ログと変更履歴に、誰の操作かを残すために使う。
func WithActor(ctx context.Context, userID int64) context.Context {
	return context.WithValue(ctx, actorKey{}, userID)
}

// actorID は ctx の利用者を返す。無ければ NULL（利用者によらない操作）。
func actorID(ctx context.Context) sql.NullInt64 {
	id, ok := ctx.Value(actorKey{}).(int64)
	return sql.NullInt64{Int64: id, Valid: ok && id > 0}
}

const userColumns = `u.id, u.organization_id, u.username, u.password_hash, u.role, u.disabled, u.must_change_password,
	u.totp_enabled, u.totp_secret, u.totp_last_step, u.created_at`

func scanUser(row interface{ Scan(...any) error }, extra ...any) (User, error) {
	var u User
	var created string
	dest := append([]any{&u.ID, &u.OrganizationID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.MustChangePassword,
		&u.TOTPEnabled, &u.TOTPSecret, &u.TOTPLastStep, &created}, extra...)
	if err := row.Scan(dest...); err != nil {
		return User{}, err
	}
	u.CreatedAt = mustTime(created)
	return u, nil
}

// CountUsers は利用者の数を返す。0 なら、最初のアカウントをまだ作っていない。
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateFirstUser は、最初のアカウント（既定の組織の管理者）を作る。利用者が1人でもいれば ErrUsersExist。
// 確認と追加を1つの文で行い、同時に来た2つの要求が両方とも通らないようにする。
func (s *Store) CreateFirstUser(ctx context.Context, username, passwordHash string) (User, error) {
	now := s.ts()
	row := s.db.QueryRowContext(ctx, `INSERT INTO users (organization_id, username, password_hash, role, password_changed_at, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)
		RETURNING id`, DefaultOrganizationID, username, passwordHash, RoleAdmin, now, now, now)
	var id int64
	if err := row.Scan(&id); errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUsersExist
	} else if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, id)
}

// CreateUser は利用者を作る。username（メールアドレス）が使われていれば ErrUsernameTaken。
func (s *Store) CreateUser(ctx context.Context, organizationID int64, username, passwordHash, role string, mustChange bool) (User, error) {
	now := s.ts()
	var id int64
	err := s.db.QueryRowContext(ctx, `INSERT INTO users (organization_id, username, password_hash, role, must_change_password, password_changed_at, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = ?)
		RETURNING id`, organizationID, username, passwordHash, role, mustChange, now, now, now, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUsernameTaken
	}
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, id)
}

// GetUser は利用者を1件返す。
func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// GetUserByUsername は、ログインの ID（小文字にそろえたメールアドレス）で利用者を返す。
func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.username = ?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// SetPassword はパスワードのハッシュを替え、その利用者のセッションを失効させる（要件定義書 v4「セッション管理」）。
// keepSessionID のセッションだけは残す（パスワードを変えた本人の、いまのセッション）。0 ならすべて失効させる。
func (s *Store) SetPassword(ctx context.Context, userID int64, passwordHash string, mustChange bool, keepSessionID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.ts()
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = ?, password_changed_at = ?, updated_at = ? WHERE id = ?`,
		passwordHash, mustChange, now, now, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateSession はセッションを作る。tokenHash は Cookie の値の SHA-256。
func (s *Store) CreateSession(ctx context.Context, userID int64, tokenHash string, expiresAt time.Time) (int64, error) {
	now := s.ts()
	var id int64
	err := s.db.QueryRowContext(ctx, `INSERT INTO sessions (user_id, token_hash, last_seen_at, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
		RETURNING id`,
		userID, tokenHash, now, expiresAt.UTC().Format(time.RFC3339Nano), now, now).Scan(&id)
	return id, err
}

// SessionByHash は、Cookie の値の SHA-256 からセッションと利用者を返す。期限の確認は呼び出し側が行う。
func (s *Store) SessionByHash(ctx context.Context, tokenHash string) (Session, User, error) {
	var se Session
	var seen, expires string
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+`, s.id, s.last_seen_at, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`, tokenHash), &se.ID, &seen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, ErrNotFound
	}
	if err != nil {
		return Session{}, User{}, err
	}
	se.UserID, se.LastSeenAt, se.ExpiresAt = u.ID, mustTime(seen), mustTime(expires)
	return se, u, nil
}

// TouchSession は、セッションを最後に使った時刻をいまにする。
func (s *Store) TouchSession(ctx context.Context, id int64) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ?, updated_at = ? WHERE id = ?`, now, now, id)
	return err
}

// DeleteSession はセッションを消す（ログアウト、期限切れ）。
func (s *Store) DeleteSession(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteStaleSessions は、期限を過ぎたセッションと、idle より長く使われていないセッションを消す。消した件数を返す。
func (s *Store) DeleteStaleSessions(ctx context.Context, idle time.Duration) (int64, error) {
	stale, err := s.staleSessions(ctx, idle)
	if err != nil {
		return 0, err
	}
	for _, id := range stale {
		if err := s.DeleteSession(ctx, id); err != nil {
			return 0, err
		}
	}
	return int64(len(stale)), nil
}

// staleSessions は、消してよいセッションの ID を返す。時刻は文字列で保存しているので、比較は読み出してから行う。
func (s *Store) staleSessions(ctx context.Context, idle time.Duration) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, last_seen_at, expires_at FROM sessions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.now()
	var stale []int64
	for rows.Next() {
		var id int64
		var seen, expires string
		if err := rows.Scan(&id, &seen, &expires); err != nil {
			return nil, err
		}
		if now.After(mustTime(expires)) || now.Sub(mustTime(seen)) > idle {
			stale = append(stale, id)
		}
	}
	return stale, rows.Err()
}

// CreateAPIToken は API トークンを作る。tokenHash はトークンの SHA-256。expiresAt が nil なら期限なし。
func (s *Store) CreateAPIToken(ctx context.Context, userID int64, name, tokenHash string, expiresAt *time.Time) (APIToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APIToken{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return APIToken{}, err
	}
	if n >= MaxAPITokens {
		return APIToken{}, ErrTooManyTokens
	}
	now := s.ts()
	var expires sql.NullString
	if expiresAt != nil {
		expires = sql.NullString{String: expiresAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO api_tokens (user_id, name, token_hash, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
		RETURNING id`,
		userID, name, tokenHash, expires, now, now).Scan(&id); err != nil {
		return APIToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return APIToken{}, err
	}
	return APIToken{ID: id, UserID: userID, Name: name, ExpiresAt: parseTime(expires), CreatedAt: mustTime(now)}, nil
}

// ListAPITokens は、利用者の API トークンを新しい順に返す。
func (s *Store) ListAPITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, name, last_used_at, expires_at, created_at FROM api_tokens WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var used, expires sql.NullString
		var created string
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &used, &expires, &created); err != nil {
			return nil, err
		}
		t.LastUsedAt, t.ExpiresAt, t.CreatedAt = parseTime(used), parseTime(expires), mustTime(created)
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken は、利用者の API トークンを1件消す。ほかの利用者のトークンは消せない。
func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// APITokenByHash は、トークンの SHA-256 から API トークンと利用者を返す。期限の確認は呼び出し側が行う。
func (s *Store) APITokenByHash(ctx context.Context, tokenHash string) (APIToken, User, error) {
	var t APIToken
	var used, expires sql.NullString
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+`, t.id, t.name, t.last_used_at, t.expires_at
		FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?`, tokenHash), &t.ID, &t.Name, &used, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, User{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, User{}, err
	}
	t.UserID, t.LastUsedAt, t.ExpiresAt = u.ID, parseTime(used), parseTime(expires)
	return t, u, nil
}

// TouchAPIToken は、API トークンを最後に使った時刻をいまにする。
func (s *Store) TouchAPIToken(ctx context.Context, id int64) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ?, updated_at = ? WHERE id = ?`, now, now, id)
	return err
}

// Organization は組織。①②では既定の1つだけ。
type Organization struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// CreateOrganization は組織を作る。①②では既定の組織だけを使うので、いまはテストからだけ呼ぶ
// （ほかの組織のデータに届かないことを確かめるため）。
func (s *Store) CreateOrganization(ctx context.Context, name string) (Organization, error) {
	now := s.ts()
	var id int64
	err := s.db.QueryRowContext(ctx, `INSERT INTO organizations (name, created_at, updated_at) VALUES (?, ?, ?)
		RETURNING id`, name, now, now).Scan(&id)
	return Organization{ID: id, Name: name}, err
}

// GetOrganization は組織を1件返す。
func (s *Store) GetOrganization(ctx context.Context, id int64) (Organization, error) {
	o := Organization{ID: id}
	err := s.db.QueryRowContext(ctx, `SELECT name FROM organizations WHERE id = ?`, id).Scan(&o.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	return o, err
}

// データの種類。OrganizationOf で、API の経路の種類からデータの持ち主の組織を引くために使う。
const (
	OwnerProject = "projects"
	OwnerScan    = "scans"
	OwnerFinding = "findings"
)

// OrganizationOf は、プロジェクト、スキャン、検出結果が、どの組織のものかを返す。無ければ ErrNotFound。
// API は、これをログインしている利用者の組織と突き合わせてから、データを返す（要件定義書 v4「認可・権限管理」）。
func (s *Store) OrganizationOf(ctx context.Context, kind string, id int64) (int64, error) {
	var q string
	switch kind {
	case OwnerProject:
		q = `SELECT organization_id FROM projects WHERE id = ?`
	case OwnerScan:
		q = `SELECT p.organization_id FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE r.id = ?`
	case OwnerFinding:
		q = `SELECT p.organization_id FROM findings f JOIN projects p ON p.id = f.project_id WHERE f.id = ?`
	default:
		return 0, ErrNotFound
	}
	var org int64
	err := s.db.QueryRowContext(ctx, q, id).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return org, err
}

// ErrLastAdmin は、最後の管理者を、停止、削除、ロールの変更でいなくしようとしたことを表す。
var ErrLastAdmin = errors.New("最後の管理者は、停止、削除、ロールの変更ができません")

// ListUsers は、組織の利用者を、作った順に返す。
func (s *Store) ListUsers(ctx context.Context, organizationID int64) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.organization_id = ? ORDER BY u.id`, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetUserIn は、組織 organizationID の利用者を1件返す。ほかの組織の利用者は ErrNotFound。
func (s *Store) GetUserIn(ctx context.Context, organizationID, id int64) (User, error) {
	return getUserIn(ctx, s.db, organizationID, id)
}

// querier は *sql.DB と *sql.Tx の両方で使える問い合わせ。
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getUserIn(ctx context.Context, q querier, organizationID, id int64) (User, error) {
	u, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.id = ? AND u.organization_id = ?`, id, organizationID))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// lockOrganization は、組織の行をトランザクションの終わりまでロックする（Issue #155）。
// 管理者の数の確認と書き込みを、同じ組織への変更どうしで直列にするため。接続は1本にしているが
// （Open）、②でプロセスが複数ある場合や、CLI のコマンドが別に DB を開く場合にも崩れないようにする。
// FOR NO KEY UPDATE どうしはぶつかるので直列になり、利用者の追加（外部キーの確認で取る FOR KEY SHARE）は待たせない。
func lockOrganization(ctx context.Context, tx *sql.Tx, organizationID int64) error {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM organizations WHERE id = ? FOR NO KEY UPDATE`, organizationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// otherActiveAdmins は、id 以外に、ログインできる管理者が組織に何人いるかを返す。
func otherActiveAdmins(ctx context.Context, q querier, organizationID, id int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE organization_id = ? AND role = ? AND disabled = 0 AND id <> ?`,
		organizationID, RoleAdmin, id).Scan(&n)
	return n, err
}

// UpdateUser は、利用者のロールと、停止しているかどうかを変える。変わった項目の名前を返す。
// 変わったら、その利用者のセッションを失効させる（古いロールのまま操作を続けさせないため）。
// ログインできる管理者が1人もいなくなる変更は、ErrLastAdmin で断る。
func (s *Store) UpdateUser(ctx context.Context, organizationID, id int64, role string, disabled bool) (User, []string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockOrganization(ctx, tx, organizationID); err != nil {
		return User{}, nil, err
	}
	cur, err := getUserIn(ctx, tx, organizationID, id)
	if err != nil {
		return User{}, nil, err
	}
	var changed []string
	if cur.Role != role {
		changed = append(changed, "role")
	}
	if cur.Disabled != disabled {
		changed = append(changed, "disabled")
	}
	if len(changed) == 0 {
		return cur, nil, nil
	}
	if cur.Role == RoleAdmin && !cur.Disabled && (role != RoleAdmin || disabled) {
		if n, err := otherActiveAdmins(ctx, tx, organizationID, id); err != nil {
			return User{}, nil, err
		} else if n == 0 {
			return User{}, nil, ErrLastAdmin
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, disabled = ?, updated_at = ? WHERE id = ?`, role, disabled, s.ts(), id); err != nil {
		return User{}, nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return User{}, nil, err
	}
	u, err := getUserIn(ctx, tx, organizationID, id)
	if err != nil {
		return User{}, nil, err
	}
	return u, changed, tx.Commit()
}

// DeleteUser は利用者を消す。ログインの情報、セッション、API トークンが消える。
// その利用者が作ったプロジェクトと結果は、組織のものとして残る。監査ログと変更履歴には、利用者の番号だけが残る
// （要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。最後の管理者は消せない。
func (s *Store) DeleteUser(ctx context.Context, organizationID, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockOrganization(ctx, tx, organizationID); err != nil {
		return err
	}
	cur, err := getUserIn(ctx, tx, organizationID, id)
	if err != nil {
		return err
	}
	if cur.Role == RoleAdmin && !cur.Disabled {
		if n, err := otherActiveAdmins(ctx, tx, organizationID, id); err != nil {
			return err
		} else if n == 0 {
			return ErrLastAdmin
		}
	}
	// sessions と api_tokens は、外部キーの ON DELETE CASCADE で消える。
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// --- 多要素認証（TOTP。Issue #81） ---

// ErrTOTPEnabled は、すでに有効な TOTP を、登録し直そうとしたことを表す。
var ErrTOTPEnabled = errors.New("多要素認証は、すでに有効です")

// SetTOTPPending は、登録の途中の TOTP のキー（暗号化した値）を置く。まだ有効にはしない。
// すでに有効なら ErrTOTPEnabled（有効なキーを、確認なしに差し替えさせない）。
func (s *Store) SetTOTPPending(ctx context.Context, userID int64, sealedSecret string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_last_step = 0, updated_at = ? WHERE id = ? AND totp_enabled = 0`,
		sealedSecret, s.ts(), userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrTOTPEnabled
	}
	return nil
}

// EnableTOTP は、登録の途中の TOTP を有効にし、復旧コード（SHA-256）を置き換える。
// step は、確認に使ったコードの時間の区切り（同じコードをログインで使い回させないため）。
func (s *Store) EnableTOTP(ctx context.Context, userID, step int64, recoveryHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.ts()
	res, err := tx.ExecContext(ctx, `UPDATE users SET totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_enabled = 0 AND totp_secret <> ''`,
		step, now, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrTOTPEnabled
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_recovery_codes (user_id, code_hash, created_at, updated_at) VALUES (?, ?, ?, ?)`, userID, h, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DisableTOTP は TOTP を解除し、キーと復旧コードを消す。
func (s *Store) DisableTOTP(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = '', totp_enabled = 0, totp_last_step = 0, updated_at = ? WHERE id = ?`, s.ts(), userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// AdvanceTOTPStep は、受け付けたコードの時間の区切りを記録する。すでに同じか先の区切りが記録されていれば false を返す
// （同じコードが、同時に来た2つの要求の両方で通らないように、確認と記録を1つの文で行う）。
func (s *Store) AdvanceTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_last_step < ?`, step, s.ts(), userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UseRecoveryCode は、復旧コード（SHA-256）を使用済みにする。まだ使っていないコードと合えば true を返す。
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, codeHash string) (bool, error) {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE totp_recovery_codes SET used_at = ?, updated_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		now, now, userID, codeHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CountRecoveryCodes は、まだ使える復旧コードの数を返す。
func (s *Store) CountRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}
