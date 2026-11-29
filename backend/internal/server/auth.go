package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// ログインとセッション（Issue #79。要件定義書 v4「ログイン」「認証方式」「セッション管理」）。

// CookieName はセッションを入れる Cookie の名前。
const CookieName = "vulnora_session"

// セッションの期限（要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
const (
	// SessionIdleTimeout を超えて使われなかったセッションは切れる。
	SessionIdleTimeout = 7 * 24 * time.Hour
	// SessionMaxAge を過ぎたセッションは、操作を続けていても切れる。
	SessionMaxAge = 30 * 24 * time.Hour
	// touchInterval は、セッションと API トークンの「最後に使った時刻」を書き直す間隔。要求のたびには書かない。
	touchInterval = time.Minute
)

// API トークンの決まり。
const (
	maxTokenNameLen    = 50
	maxTokenExpiryDays = 365
)

// identity は、認証を通った要求が誰のものかを表す。
type identity struct {
	User store.User
	// SessionID は、Cookie のセッションで認証したときのセッション。API トークンのときは 0。
	SessionID int64
	// ViaToken は、Authorization ヘッダーの API トークンで認証したことを表す（CLI など。Cookie を使わない）。
	ViaToken bool
}

// identityFrom は、認証を通った要求の利用者を返す。
func identityFrom(ctx context.Context) (identity, bool) {
	id, ok := ctx.Value(keyIdentity).(identity)
	return id, ok
}

// organizationID は、ログインしている利用者の組織を返す。認証を通っていなければ 0（どの組織にも合わない）。
func organizationID(r *http.Request) int64 {
	id, _ := identityFrom(r.Context())
	return id.User.OrganizationID
}

// publicRoutes は、ログインしていなくても呼べる API。これ以外は、すべて認証を必要とする。
var publicRoutes = map[string]bool{
	"GET /api/auth/status": true,
	"POST /api/auth/setup": true,
	"POST /api/auth/login": true,
}

// passwordChangeRoutes は、パスワードの変更を求められている利用者（仮のパスワードでログインした利用者）でも呼べる API。
var passwordChangeRoutes = map[string]bool{
	"GET /api/me":           true,
	"PUT /api/me/password":  true,
	"POST /api/auth/logout": true,
}

// requireAuth は、Cookie のセッション（画面）か Authorization ヘッダーの API トークン（CLI）で利用者を確かめる。
// publicRoutes 以外は、確かめられなければ 401 を返す。確認は個別のハンドラではなく、ここで行う。
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.Method + " " + r.URL.Path
		id, ok, err := s.authenticate(r)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		if !ok {
			if !publicRoutes[route] {
				msg := "ログインが必要です"
				if r.Header.Get("Authorization") != "" {
					msg = "API トークンが無効です（失効したか、期限が切れています）。画面で発行し直してください"
				}
				writeError(w, r, http.StatusUnauthorized, "unauthorized", msg)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if id.User.MustChangePassword && !passwordChangeRoutes[route] {
			writeError(w, r, http.StatusForbidden, "password_change_required", "パスワードを変更してください")
			return
		}
		ctx := context.WithValue(r.Context(), keyIdentity, id)
		next.ServeHTTP(w, r.WithContext(store.WithActor(ctx, id.User.ID)))
	})
}

// authenticate は要求の利用者を返す。Authorization ヘッダーがあれば、Cookie は見ない。
func (s *Server) authenticate(r *http.Request) (identity, bool, error) {
	ctx := r.Context()
	now := s.now()
	if h := r.Header.Get("Authorization"); h != "" {
		v, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || v == "" {
			return identity{}, false, nil
		}
		t, u, err := s.Store.APITokenByHash(ctx, auth.HashToken(v))
		if errors.Is(err, store.ErrNotFound) {
			return identity{}, false, nil
		}
		if err != nil {
			return identity{}, false, err
		}
		if u.Disabled || (t.ExpiresAt != nil && now.After(*t.ExpiresAt)) {
			return identity{}, false, nil
		}
		if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) > touchInterval {
			if err := s.Store.TouchAPIToken(ctx, t.ID); err != nil {
				return identity{}, false, err
			}
		}
		return identity{User: u, ViaToken: true}, true, nil
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return identity{}, false, nil
	}
	se, u, err := s.Store.SessionByHash(ctx, auth.HashToken(c.Value))
	if errors.Is(err, store.ErrNotFound) {
		return identity{}, false, nil
	}
	if err != nil {
		return identity{}, false, err
	}
	if now.After(se.ExpiresAt) || now.Sub(se.LastSeenAt) > SessionIdleTimeout {
		if err := s.Store.DeleteSession(ctx, se.ID); err != nil {
			return identity{}, false, err
		}
		return identity{}, false, nil
	}
	if u.Disabled {
		return identity{}, false, nil
	}
	if now.Sub(se.LastSeenAt) > touchInterval {
		if err := s.Store.TouchSession(ctx, se.ID); err != nil {
			return identity{}, false, err
		}
	}
	return identity{User: u, SessionID: se.ID}, true, nil
}

// now は現在の時刻を返す。テストで差し替えられるよう、Server.Now があればそれを使う。
func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// scopedKinds は、経路の2つ目の要素（/api/{種類}/{id}/…）のうち、組織のデータを指すもの。
var scopedKinds = map[string]string{
	"projects": store.OwnerProject,
	"scans":    store.OwnerScan,
	"findings": store.OwnerFinding,
}

// orgScope は、経路が指すプロジェクト、スキャン、検出結果が、ログインしている利用者の組織のものかを確かめる。
// ほかの組織のものなら、無いときと同じ 404 を返す（あるかどうかも教えない）。
// 個別のハンドラで確かめると漏れるので、ここでまとめて行う（要件定義書 v4「認可・権限管理」）。
// プロジェクトの下にある文書、構成図、アップロードは、ハンドラがプロジェクトの ID と組で引く。
func (s *Server) orgScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
		kind, scoped := scopedKinds[parts[0]]
		if !scoped || len(parts) < 2 {
			next.ServeHTTP(w, r)
			return
		}
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || id <= 0 {
			next.ServeHTTP(w, r) // ハンドラが 400 か 404 を返す
			return
		}
		org, err := s.Store.OrganizationOf(r.Context(), kind, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, r, err)
			return
		}
		if err != nil || org != organizationID(r) {
			writeError(w, r, http.StatusNotFound, "not_found", "見つかりません")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routesAuth(api *router) {
	api.handle("GET /api/auth/status", roleAny, s.authStatus)
	api.handle("POST /api/auth/setup", roleAny, s.setup)
	api.handle("POST /api/auth/login", roleAny, s.login)
	api.handle("POST /api/auth/logout", roleAny, s.logout)
	api.handle("GET /api/me", roleAny, s.getMe)
	api.handle("PUT /api/me/password", roleAny, s.sessionOnly(s.changePassword))
	api.handle("GET /api/me/tokens", roleAny, s.listTokens)
	api.handle("POST /api/me/tokens", roleAny, s.sessionOnly(s.createToken))
	api.handle("DELETE /api/me/tokens/{tokenId}", roleAny, s.sessionOnly(s.deleteToken))
}

// sessionOnly は、画面のセッションでログインしているときだけ通す。
// API トークンからは、パスワードの変更や新しいトークンの発行をさせない（トークンが漏れても、アカウントを乗っ取れないように）。
func (s *Server) sessionOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if id, _ := identityFrom(r.Context()); id.SessionID == 0 {
			writeError(w, r, http.StatusForbidden, "session_required", "この操作は、画面にログインして行ってください")
			return
		}
		next(w, r)
	}
}

// authStatus は、最初のアカウントを作る必要があるかを返す。ログインの前に、画面がどちらを出すかを決めるために使う。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"setupRequired": n == 0})
}

// setupHelp は、最初のアカウント用のコードが無効なときの案内。
const setupHelp = "コードが無効です（1回限り、10分で失効）。`vulnora setup-url`（Docker では `docker compose -f infra/compose.yaml exec vulnora vulnora setup-url`）で新しい URL を発行して、開き直してください"

type setupReq struct {
	Code     string `json:"code"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// setup は、最初のアカウント（管理者）を作ってログインさせる。
// 起動時に表示する1回限りの URL のコードが要る。利用者が1人でもいれば使えない（要件定義書 v4「ログイン」）。
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req setupReq
	if !decodeJSON(w, r, &req) {
		return
	}
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if n > 0 {
		writeError(w, r, http.StatusConflict, "already_set_up", "すでにアカウントがあります。ログインしてください")
		return
	}
	// 入力の誤りでコードを使い切らないよう、コードを確かめる前に検証する。
	username := auth.NormalizeUsername(req.Username)
	if msg := auth.ValidateUsername(username); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if msg := auth.ValidatePassword(req.Password, username); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if !s.Setup.Redeem(req.Code) {
		writeError(w, r, http.StatusUnauthorized, "invalid_code", setupHelp)
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	u, err := s.Store.CreateFirstUser(r.Context(), username, hash)
	if errors.Is(err, store.ErrUsersExist) {
		writeError(w, r, http.StatusConflict, "already_set_up", "すでにアカウントがあります。ログインしてください")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	r = r.WithContext(store.WithActor(r.Context(), u.ID))
	s.audit(r, "auth.setup", "user", u.ID, "role="+u.Role)
	if !s.startSession(w, r, u) {
		return
	}
	s.writeMe(w, r, u)
}

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Code は、多要素認証（TOTP）を有効にしている利用者の、認証アプリのコードか復旧コード（Issue #81）。
	Code string `json:"code"`
}

// loginFailed は、ログインに失敗したときの文言。メールアドレスとパスワードのどちらが違うかを教えない。
const loginFailed = "メールアドレスまたはパスワードが違います"

// login は、メールアドレスとパスワードを確かめ、セッションを Cookie で渡す。
// 失敗が続いたら待たせる。利用者がいるかどうかで、応答の中身も時間も変えない（要件定義書 v4 7章「認証」）。
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if !decodeJSON(w, r, &req) {
		return
	}
	username := auth.NormalizeUsername(req.Username)
	if username == "" || len(username) > auth.MaxUsernameLen || req.Password == "" {
		writeError(w, r, http.StatusUnauthorized, "login_failed", loginFailed)
		return
	}
	if s.throttled(w, r, username) {
		return
	}
	u, err := s.Store.GetUserByUsername(r.Context(), username)
	found := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, r, err)
		return
	}
	ok := false
	if found {
		ok = auth.VerifyPassword(u.PasswordHash, req.Password)
	} else {
		auth.VerifyDummy(req.Password)
	}
	if !ok || u.Disabled {
		s.Throttle.Fail(username)
		// 監査ログには、いた利用者の番号だけを残す。入力されたメールアドレスは残さない（パスワードを打ち間違えたものかもしれない）。
		if found {
			r = r.WithContext(store.WithActor(r.Context(), u.ID))
		}
		s.audit(r, "auth.login_failed", "user", u.ID, "")
		writeError(w, r, http.StatusUnauthorized, "login_failed", loginFailed)
		return
	}
	r = r.WithContext(store.WithActor(r.Context(), u.ID))
	// 多要素認証（TOTP）を有効にしている利用者は、パスワードのあとにコードを確かめる（Issue #81）。
	result, usedRecovery, err := s.checkSecondFactor(r, u, req.Code)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	switch result {
	case secondFactorRequired:
		// パスワードは合っている。失敗には数えず、画面にコードの入力欄を出させる。
		writeError(w, r, http.StatusUnauthorized, "totp_required", "認証アプリのコードを入力してください")
		return
	case secondFactorFailed:
		// コードの総当たりも、パスワードと同じ回数で止める。
		s.Throttle.Fail(username)
		s.audit(r, "auth.totp_failed", "user", u.ID, "")
		writeError(w, r, http.StatusUnauthorized, "totp_failed", "コードが違います。認証アプリのいまのコードか、まだ使っていない復旧コードを入力してください")
		return
	}
	s.Throttle.Reset(username)
	s.audit(r, "auth.login", "user", u.ID, "")
	if usedRecovery {
		s.audit(r, "auth.recovery_code_used", "user", u.ID, "")
	}
	if !s.startSession(w, r, u) {
		return
	}
	s.writeMe(w, r, u)
}

// throttled は、ログインの ID key のログインを待たせている最中なら、429 を書いて true を返す。
func (s *Server) throttled(w http.ResponseWriter, r *http.Request, key string) bool {
	wait := s.Throttle.Wait(key)
	if wait <= 0 {
		return false
	}
	sec := int(math.Ceil(wait.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(sec))
	writeError(w, r, http.StatusTooManyRequests, "too_many_attempts",
		"ログインの失敗が続いたため、しばらく待ってからやり直してください（あと約 "+strconv.Itoa((sec+59)/60)+" 分）")
	return true
}

// startSession は新しいセッションを作り、Cookie で渡す。ログインのたびに作り直し、前の値は引き継がない。
// 失敗したらエラーを書いて false を返す。
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u store.User) bool {
	// いまの Cookie のセッションが残っていれば消す（同じブラウザでログインし直したとき）。
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		if old, _, err := s.Store.SessionByHash(r.Context(), auth.HashToken(c.Value)); err == nil {
			_ = s.Store.DeleteSession(r.Context(), old.ID)
		}
	}
	token, err := auth.NewToken()
	if err != nil {
		s.internalError(w, r, err)
		return false
	}
	expires := s.now().Add(SessionMaxAge)
	if _, err := s.Store.CreateSession(r.Context(), u.ID, auth.HashToken(token), expires); err != nil {
		s.internalError(w, r, err)
		return false
	}
	s.setSessionCookie(w, token, expires)
	return true
}

// setSessionCookie はセッションの Cookie を書く。token が空なら消す。
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	// ①では Secure を付けない。http://127.0.0.1 で配信しており、付けるとブラウザによっては Cookie を保存しない。
	// ②セルフホストは、公開の URL が https なので Secure を付ける（Issue #88）。
	c := &http.Cookie{ //nolint:gosec // G124: 上記のとおり。HttpOnly と SameSite=Strict は付けている
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   s.PublicURL != nil,
		SameSite: http.SameSiteStrictMode,
	}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// logout はいまのセッションを消す。
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	if id.SessionID != 0 {
		if err := s.Store.DeleteSession(r.Context(), id.SessionID); err != nil {
			s.internalError(w, r, err)
			return
		}
		s.audit(r, "auth.logout", "user", id.User.ID, "")
	}
	s.setSessionCookie(w, "", time.Unix(0, 0))
	w.WriteHeader(http.StatusNoContent)
}

// meResponse は、ログインしている利用者の情報。
type meResponse struct {
	store.User
	Organization store.Organization `json:"organization"`
	// RecoveryCodesLeft は、まだ使える復旧コードの数。多要素認証が無効なら 0。
	RecoveryCodesLeft int `json:"recoveryCodesLeft"`
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	s.writeMe(w, r, id.User)
}

func (s *Server) writeMe(w http.ResponseWriter, r *http.Request, u store.User) {
	org, err := s.Store.GetOrganization(r.Context(), u.OrganizationID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	left := 0
	if u.TOTPEnabled {
		if left, err = s.Store.CountRecoveryCodes(r.Context(), u.ID); err != nil {
			s.internalError(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, meResponse{User: u, Organization: org, RecoveryCodesLeft: left})
}

type passwordReq struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

// changePassword は自分のパスワードを変える。いまのパスワードを確かめ、ほかのセッションを失効させる。
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	var req passwordReq
	if !decodeJSON(w, r, &req) {
		return
	}
	// いまのパスワードの総当たりも、ログインと同じ回数で止める。
	if s.throttled(w, r, id.User.Username) {
		return
	}
	if !auth.VerifyPassword(id.User.PasswordHash, req.CurrentPassword) {
		s.Throttle.Fail(id.User.Username)
		s.audit(r, "auth.password_change_failed", "user", id.User.ID, "")
		writeError(w, r, http.StatusBadRequest, "wrong_password", "いまのパスワードが違います")
		return
	}
	s.Throttle.Reset(id.User.Username)
	if msg := auth.ValidatePassword(req.NewPassword, id.User.Username); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "いまのパスワードと別のものにしてください")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.Store.SetPassword(r.Context(), id.User.ID, hash, false, id.SessionID); s.storeError(w, r, err) {
		return
	}
	s.audit(r, "auth.password_change", "user", id.User.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

// --- API トークン ---

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	items, err := s.Store.ListAPITokens(r.Context(), id.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, len(items), 0, store.MaxAPITokens)
}

type tokenReq struct {
	Name string `json:"name"`
	// ExpiresInDays は期限までの日数。0 なら期限なし。
	ExpiresInDays int `json:"expiresInDays"`
}

// tokenResponse は、発行した API トークン。Token（値そのもの）を返すのは、このときだけ。
type tokenResponse struct {
	store.APIToken
	Token string `json:"token"`
}

// createToken は API トークンを発行する。値は DB に置かないので、あとからは表示できない。
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	var req tokenReq
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if msg := validateTokenName(name); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > maxTokenExpiryDays {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "期限は 0（期限なし）〜365 日にしてください")
		return
	}
	var expires *time.Time
	if req.ExpiresInDays > 0 {
		t := s.now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour).UTC()
		expires = &t
	}
	raw, err := auth.NewToken()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	token := auth.APITokenPrefix + raw
	t, err := s.Store.CreateAPIToken(r.Context(), id.User.ID, name, auth.HashToken(token), expires)
	if errors.Is(err, store.ErrTooManyTokens) {
		writeError(w, r, http.StatusConflict, "too_many_tokens", "API トークンは "+strconv.Itoa(store.MaxAPITokens)+" 個までです。使っていないものを失効させてください")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	// 監査ログには、トークンの名前を残さない（利用者が自由に書ける文字列のため）。
	s.audit(r, "token.create", "api_token", t.ID, "")
	writeJSON(w, http.StatusCreated, tokenResponse{APIToken: t, Token: token})
}

func validateTokenName(name string) string {
	if name == "" {
		return "トークンの名前を入力してください"
	}
	if utf8.RuneCountInString(name) > maxTokenNameLen {
		return "トークンの名前は50文字以内にしてください"
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "トークンの名前に制御文字は使えません"
		}
	}
	return ""
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	tokenID, err := strconv.ParseInt(r.PathValue("tokenId"), 10, 64)
	if err != nil || tokenID <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "トークンの ID が不正です")
		return
	}
	if err := s.Store.DeleteAPIToken(r.Context(), id.User.ID, tokenID); s.storeError(w, r, err) {
		return
	}
	s.audit(r, "token.delete", "api_token", tokenID, "")
	w.WriteHeader(http.StatusNoContent)
}
