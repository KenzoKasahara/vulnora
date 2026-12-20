package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// テスト用のパスワード。ランダムに作った、どこでも使っていない値。
const (
	testPassword  = "kettle-River-91-plum" //nolint:gosec // G101: テスト用に作った、どこでも使っていない値
	testPassword2 = "anchor-Maple-47-dusk" //nolint:gosec // G101: 同上
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// browser は、画面からの要求（同じ Origin、JSON）に付けるオプション。
func browser(extra ...reqOpt) []reqOpt {
	return append([]reqOpt{withOrigin(testOrig), withJSON()}, extra...)
}

// sessionCookie は、応答が渡したセッションの Cookie を返す。無ければ nil。
func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == CookieName {
			return c
		}
	}
	return nil
}

// addPasswordUser は、パスワードでログインできる利用者を作る。
func addPasswordUser(t *testing.T, s *Server, orgID int64, username, password string, mustChange bool) store.User {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Store.CreateUser(context.Background(), orgID, username, hash, store.RoleAdmin, mustChange)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// login はログインして、セッションの Cookie の値を返す。
func login(t *testing.T, h http.Handler, username, password string) string {
	t.Helper()
	body := `{"username":"` + username + `","password":"` + password + `"}`
	w := do(t, h, http.MethodPost, "/api/auth/login", strings.NewReader(body), browser()...)
	c := sessionCookie(w)
	if w.Code != http.StatusOK || c == nil || c.Value == "" {
		t.Fatalf("login: status = %d, body = %s", w.Code, w.Body)
	}
	return c.Value
}

// TestSetup は、最初のアカウントが、起動時の1回限りのコードからだけ作れることを確かめる（要件定義書 v4 13章 Phase 4 の受入基準）。
func TestSetup(t *testing.T) {
	s := newBareTestServer(t)
	h := s.Handler()
	code, err := s.Setup.Issue()
	if err != nil {
		t.Fatal(err)
	}
	status := func() string {
		w := do(t, h, http.MethodGet, "/api/auth/status", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("status: %d", w.Code)
		}
		return strings.TrimSpace(w.Body.String())
	}
	if got := status(); got != `{"setupRequired":true}` {
		t.Fatalf("利用者がいないとき: %s", got)
	}
	// ログインしないと、どの API も使えない。
	if w := do(t, h, http.MethodGet, "/api/projects", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("ログインなしで API を呼べた: %d", w.Code)
	}

	body := func(code, user, pw string) string {
		b, _ := json.Marshal(map[string]string{"code": code, "username": user, "password": pw})
		return string(b)
	}
	tests := []struct {
		name     string
		body     string
		opts     []reqOpt
		wantCode int
		wantBody string
	}{
		{"Origin なし", body(code, "kenzo@example.com", testPassword), []reqOpt{withJSON()}, http.StatusForbidden, "invalid_origin"},
		{"別の Origin", body(code, "kenzo@example.com", testPassword), []reqOpt{withOrigin("http://evil.example"), withJSON()}, http.StatusForbidden, "invalid_origin"},
		{"誤ったコード", body("wrong", "kenzo@example.com", testPassword), browser(), http.StatusUnauthorized, "setup-url"},
		{"コードなし", body("", "kenzo@example.com", testPassword), browser(), http.StatusUnauthorized, "invalid_code"},
		{"短いパスワード（コードは使い切らない）", body(code, "kenzo@example.com", "short"), browser(), http.StatusBadRequest, "12 文字以上"},
		{"よく使われるパスワード", body(code, "kenzo@example.com", "Password1234"), browser(), http.StatusBadRequest, "よく使われる"},
		{"メールアドレスの @ より前を含むパスワード", body(code, "kenzo@example.com", "kenzo-2026-secret"), browser(), http.StatusBadRequest, "メールアドレスを含めない"},
		{"メールアドレスでない ID", body(code, "kenzo", testPassword), browser(), http.StatusBadRequest, "メールアドレスの形"},
		{"空白を含む ID", body(code, "ke nzo@example.com", testPassword), browser(), http.StatusBadRequest, "メールアドレスの形"},
		{"未知のフィールド", `{"code":"` + code + `","username":"kenzo@example.com","password":"` + testPassword + `","role":"admin"}`, browser(), http.StatusBadRequest, "JSON が不正"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPost, "/api/auth/setup", strings.NewReader(tt.body), tt.opts...)
			if w.Code != tt.wantCode || !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			if sessionCookie(w) != nil {
				t.Fatal("失敗したのに Cookie を渡した")
			}
		})
	}
	if got := status(); got != `{"setupRequired":true}` {
		t.Fatalf("失敗のあと: %s", got)
	}

	w := do(t, h, http.MethodPost, "/api/auth/setup", strings.NewReader(body(code, " Kenzo@Example.com ", testPassword)), browser()...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"kenzo@example.com"`) || !strings.Contains(w.Body.String(), `"role":"admin"`) {
		t.Fatalf("setup: status = %d, body = %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "argon2") || strings.Contains(strings.ToLower(w.Body.String()), "password\":\"") {
		t.Fatalf("応答にパスワードのハッシュが入っている: %s", w.Body)
	}
	c := sessionCookie(w)
	if c == nil || len(c.Value) != 64 || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("Cookie が不正: %+v", c)
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withCookie(c.Value)); w.Code != http.StatusOK {
		t.Fatalf("作ったアカウントで API を呼べない: %d", w.Code)
	}
	if got := status(); got != `{"setupRequired":false}` {
		t.Fatalf("作ったあと: %s", got)
	}
	// DB には、パスワードそのものも、セッションの値そのものも置かない。
	u, err := s.Store.GetUserByUsername(t.Context(), "kenzo@example.com")
	if err != nil || !strings.HasPrefix(u.PasswordHash, "$argon2id$") || strings.Contains(u.PasswordHash, testPassword) {
		t.Fatalf("ハッシュ = %q, err = %v", u.PasswordHash, err)
	}
	if _, _, err := s.Store.SessionByHash(t.Context(), c.Value); err == nil {
		t.Fatal("セッションの値を、ハッシュにせずに保存している")
	}

	// 利用者が1人でもいれば、新しいコードがあっても作れない。
	code2, err := s.Setup.Issue()
	if err != nil {
		t.Fatal(err)
	}
	w = do(t, h, http.MethodPost, "/api/auth/setup", strings.NewReader(body(code2, "attacker@example.com", testPassword2)), browser()...)
	if w.Code != http.StatusConflict || sessionCookie(w) != nil {
		t.Fatalf("2人目を作れた: status = %d, body = %s", w.Code, w.Body)
	}
}

// TestLogin は、ログインの成否と、失敗が続いたときの待ち時間を確かめる。
// いる利用者といない利用者で、応答が同じになること（アカウントの有無が分からないこと）も確かめる。
func TestLogin(t *testing.T) {
	s := newBareTestServer(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	s.Throttle = auth.NewThrottleWithClock(func() time.Time { return now })
	h := s.Handler()
	addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo", testPassword, false)

	post := func(user, pw string, opts ...reqOpt) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
		if opts == nil {
			opts = browser()
		}
		return do(t, h, http.MethodPost, "/api/auth/login", strings.NewReader(string(b)), opts...)
	}
	// 応答から、要求ごとに変わる requestId を除く。
	message := func(w *httptest.ResponseRecorder) string {
		var b errorBody
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
		return b.Error.Code + ": " + b.Error.Message
	}

	if w := post("kenzo", testPassword, withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なしのログイン: %d", w.Code)
	}
	if w := post("kenzo", testPassword, withOrigin("http://evil.example"), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("別の Origin からのログイン: %d", w.Code)
	}

	wrong := post("kenzo", "wrong-password-000")
	unknown := post("nobody", "wrong-password-000")
	if wrong.Code != http.StatusUnauthorized || unknown.Code != http.StatusUnauthorized || message(wrong) != message(unknown) {
		t.Fatalf("いる利用者 = %d %s, いない利用者 = %d %s", wrong.Code, message(wrong), unknown.Code, message(unknown))
	}
	if sessionCookie(wrong) != nil {
		t.Fatal("失敗したのに Cookie を渡した")
	}
	for _, tt := range []struct{ name, user, pw string }{
		{"空の ID", "", testPassword},
		{"空のパスワード", "kenzo", ""},
		{"長すぎる ID", strings.Repeat("a", 300), testPassword},
	} {
		if w := post(tt.user, tt.pw); w.Code != http.StatusUnauthorized || message(w) != message(wrong) {
			t.Fatalf("%s: %d %s", tt.name, w.Code, message(w))
		}
	}

	// 成功。ログインの ID は大文字と小文字を区別しない。ログインのたびに、セッションを作り直す。
	w1 := post("Kenzo", testPassword)
	w2 := post("kenzo", testPassword)
	c1, c2 := sessionCookie(w1), sessionCookie(w2)
	if w1.Code != http.StatusOK || w2.Code != http.StatusOK || c1 == nil || c2 == nil || c1.Value == c2.Value {
		t.Fatalf("login: %d, %d, %+v, %+v", w1.Code, w2.Code, c1, c2)
	}
	if !c1.HttpOnly || c1.SameSite != http.SameSiteStrictMode || c1.Expires.Sub(now) > SessionMaxAge+time.Minute || c1.Expires.Sub(now) < SessionMaxAge-time.Minute {
		t.Fatalf("Cookie が不正: %+v", c1)
	}
	// 同じブラウザでログインし直したら、前のセッションは使えなくなる。
	w3 := post("kenzo", testPassword, append(browser(), withCookie(c1.Value))...)
	if w3.Code != http.StatusOK {
		t.Fatalf("ログインし直し: %d", w3.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(c1.Value)); w.Code != http.StatusUnauthorized {
		t.Fatalf("前のセッションが使える: %d", w.Code)
	}

	// 5回続けて失敗したら待たされる。いない利用者でも同じ。待たされている間は、正しいパスワードでも通らない。
	for _, user := range []string{"kenzo", "nobody"} {
		// kenzo は上で1回失敗し、成功で回数を忘れている。nobody は上で1回失敗している。
		for i := 0; i < 5; i++ {
			post(user, "wrong-password-000")
		}
		w := post(user, testPassword)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || sessionCookie(w) != nil {
			t.Fatalf("%s: 失敗が続いても待たされない: %d %s", user, w.Code, w.Body)
		}
	}
	if a, b := post("kenzo", testPassword), post("nobody", testPassword); a.Code != b.Code || !strings.Contains(a.Body.String(), "too_many_attempts") {
		t.Fatalf("待たされ方が違う: %d, %d", a.Code, b.Code)
	}
	// 待ち時間が過ぎたら、ログインできる。
	now = now.Add(16 * time.Minute)
	if w := post("kenzo", testPassword); w.Code != http.StatusOK {
		t.Fatalf("待ち時間のあと: %d %s", w.Code, w.Body)
	}
}

// TestSessionLifetime は、セッションが、ログアウト、無操作、期限で切れることを確かめる。
func TestSessionLifetime(t *testing.T) {
	s := newBareTestServer(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	h := s.Handler()
	u := addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo", testPassword, false)
	me := func(cookie string) int {
		return do(t, h, http.MethodGet, "/api/me", nil, withCookie(cookie)).Code
	}

	// ログアウト。
	c := login(t, h, "kenzo", testPassword)
	if me(c) != http.StatusOK {
		t.Fatal("ログインした直後に使えない")
	}
	if w := do(t, h, http.MethodPost, "/api/auth/logout", nil, withCookie(c)); w.Code != http.StatusForbidden {
		t.Fatalf("Origin なしでログアウトできた: %d", w.Code)
	}
	w := do(t, h, http.MethodPost, "/api/auth/logout", nil, withCookie(c), withOrigin(testOrig))
	if cleared := sessionCookie(w); w.Code != http.StatusNoContent || cleared == nil || cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout: status = %d, cookie = %+v", w.Code, cleared)
	}
	if me(c) != http.StatusUnauthorized {
		t.Fatal("ログアウトのあともセッションが使える")
	}

	// 無操作で7日を超えたら切れる。
	c = login(t, h, "kenzo", testPassword)
	now = now.Add(SessionIdleTimeout - time.Hour)
	if me(c) != http.StatusOK {
		t.Fatal("7日たつ前に切れた")
	}
	now = now.Add(SessionIdleTimeout + 2*time.Hour)
	if me(c) != http.StatusUnauthorized {
		t.Fatal("無操作で7日を超えても切れない")
	}
	if _, _, err := s.Store.SessionByHash(t.Context(), auth.HashToken(c)); err == nil {
		t.Fatal("切れたセッションが DB に残っている")
	}

	// 期限（最長 30 日）を過ぎたら、使っていても切れる。
	now = time.Now()
	const expired = "0000000000000000000000000000000000000000000000000000000000000001"
	if _, err := s.Store.CreateSession(t.Context(), u.ID, auth.HashToken(expired), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if me(expired) != http.StatusUnauthorized {
		t.Fatal("期限を過ぎたセッションが使える")
	}
	// でたらめな値。
	if me("unknown") != http.StatusUnauthorized || me("") != http.StatusUnauthorized {
		t.Fatal("でたらめな Cookie で通った")
	}
}

// TestChangePassword は、パスワードを変えると、ほかのセッションが失効し、API トークンは残ることを確かめる。
func TestChangePassword(t *testing.T) {
	s := newBareTestServer(t)
	h := s.Handler()
	u := addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo", testPassword, false)
	mine := login(t, h, "kenzo", testPassword)
	other := login(t, h, "kenzo", testPassword)
	const bearer = "vln_00000000000000000000000000000000000000000000000000000000000000aa"
	if _, err := s.Store.CreateAPIToken(t.Context(), u.ID, "cli", auth.HashToken(bearer), nil); err != nil {
		t.Fatal(err)
	}
	body := func(cur, next string) string {
		b, _ := json.Marshal(map[string]string{"currentPassword": cur, "newPassword": next})
		return string(b)
	}
	tests := []struct {
		name     string
		body     string
		opts     []reqOpt
		wantCode int
		wantBody string
	}{
		{"ログインなし", body(testPassword, testPassword2), browser(), http.StatusUnauthorized, "unauthorized"},
		{"Origin なし", body(testPassword, testPassword2), []reqOpt{withCookie(mine), withJSON()}, http.StatusForbidden, "invalid_origin"},
		{"API トークンからは変えられない", body(testPassword, testPassword2), []reqOpt{withBearer(bearer), withJSON()}, http.StatusForbidden, "session_required"},
		{"いまのパスワードが違う", body("wrong-password-000", testPassword2), browser(withCookie(mine)), http.StatusBadRequest, "wrong_password"},
		{"新しいパスワードが短い", body(testPassword, "short"), browser(withCookie(mine)), http.StatusBadRequest, "12 文字以上"},
		{"いまと同じパスワード", body(testPassword, testPassword), browser(withCookie(mine)), http.StatusBadRequest, "別のもの"},
		{"変更できる", body(testPassword, testPassword2), browser(withCookie(mine)), http.StatusNoContent, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPut, "/api/me/password", strings.NewReader(tt.body), tt.opts...)
			if w.Code != tt.wantCode || !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
		})
	}
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(mine)); w.Code != http.StatusOK {
		t.Fatalf("変えた本人のセッションが切れた: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(other)); w.Code != http.StatusUnauthorized {
		t.Fatalf("ほかのセッションが失効していない: %d", w.Code)
	}
	// API トークンは消さない（2026-12-06 の利用者の決定。#356）。漏れたものは本人が画面で失効させる。
	if w := do(t, h, http.MethodGet, "/api/me", nil, withBearer(bearer)); w.Code != http.StatusOK {
		t.Fatalf("パスワードを変えたら API トークンが使えなくなった: %d", w.Code)
	}
	b, _ := json.Marshal(map[string]string{"username": "kenzo", "password": testPassword})
	if w := do(t, h, http.MethodPost, "/api/auth/login", strings.NewReader(string(b)), browser()...); w.Code != http.StatusUnauthorized {
		t.Fatalf("古いパスワードでログインできた: %d", w.Code)
	}
	login(t, h, "kenzo", testPassword2)
}

// TestMustChangePassword は、仮のパスワードの利用者が、パスワードを変えるまでほかの操作をできないことを確かめる。
func TestMustChangePassword(t *testing.T) {
	s := newBareTestServer(t)
	h := s.Handler()
	addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo", testPassword, true)
	c := login(t, h, "kenzo", testPassword)

	for _, tt := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/projects", http.StatusForbidden},
		{http.MethodPost, "/api/projects", http.StatusForbidden},
		{http.MethodGet, "/api/me/tokens", http.StatusForbidden},
		{http.MethodPost, "/api/me/tokens", http.StatusForbidden},
		{http.MethodGet, "/api/settings/ai", http.StatusForbidden},
		{http.MethodGet, "/api/me", http.StatusOK},
	} {
		w := do(t, h, tt.method, tt.path, strings.NewReader(`{"name":"x"}`), browser(withCookie(c))...)
		if w.Code != tt.want {
			t.Fatalf("%s %s: status = %d, want %d, body = %s", tt.method, tt.path, w.Code, tt.want, w.Body)
		}
		if tt.want == http.StatusForbidden && !strings.Contains(w.Body.String(), "password_change_required") {
			t.Fatalf("%s %s: body = %s", tt.method, tt.path, w.Body)
		}
	}
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(c)); !strings.Contains(w.Body.String(), `"mustChangePassword":true`) {
		t.Fatalf("me: %s", w.Body)
	}
	b, _ := json.Marshal(map[string]string{"currentPassword": testPassword, "newPassword": testPassword2})
	if w := do(t, h, http.MethodPut, "/api/me/password", strings.NewReader(string(b)), browser(withCookie(c))...); w.Code != http.StatusNoContent {
		t.Fatalf("パスワードの変更: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withCookie(c)); w.Code != http.StatusOK {
		t.Fatalf("パスワードを変えたあとも使えない: %d", w.Code)
	}
}

// TestAPITokens は、API トークンの発行、利用、失効、期限を確かめる。
func TestAPITokens(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	h := s.Handler()
	create := func(body string, opts ...reqOpt) *httptest.ResponseRecorder {
		return do(t, h, http.MethodPost, "/api/me/tokens", strings.NewReader(body), opts...)
	}
	tests := []struct {
		name     string
		body     string
		opts     []reqOpt
		wantCode int
		wantBody string
	}{
		{"ログインなし", `{"name":"ci"}`, browser(), http.StatusUnauthorized, "unauthorized"},
		{"API トークンからは発行できない", `{"name":"ci"}`, []reqOpt{withBearer(testToken), withJSON()}, http.StatusForbidden, "session_required"},
		{"名前なし", `{"name":"  "}`, browser(withCookie(testToken)), http.StatusBadRequest, "名前を入力"},
		{"長い名前", `{"name":"` + strings.Repeat("あ", 51) + `"}`, browser(withCookie(testToken)), http.StatusBadRequest, "50文字以内"},
		{"期限が長すぎる", `{"name":"ci","expiresInDays":366}`, browser(withCookie(testToken)), http.StatusBadRequest, "365 日"},
		{"期限が負", `{"name":"ci","expiresInDays":-1}`, browser(withCookie(testToken)), http.StatusBadRequest, "365 日"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := create(tt.body, tt.opts...); w.Code != tt.wantCode || !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
		})
	}

	type created struct {
		ID        int64      `json:"id"`
		Token     string     `json:"token"`
		ExpiresAt *time.Time `json:"expiresAt"`
	}
	issue := func(body string) created {
		t.Helper()
		w := create(body, browser(withCookie(testToken))...)
		var c created
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("status = %d, body = %s, err = %v", w.Code, w.Body, err)
		}
		if !strings.HasPrefix(c.Token, auth.APITokenPrefix) || len(c.Token) != len(auth.APITokenPrefix)+64 {
			t.Fatalf("トークンの形が違う: %q", c.Token)
		}
		return c
	}
	forever := issue(`{"name":"cli"}`)
	short := issue(`{"name":"ci","expiresInDays":1}`)
	if forever.ExpiresAt != nil || short.ExpiresAt == nil {
		t.Fatalf("期限: %v, %v", forever.ExpiresAt, short.ExpiresAt)
	}
	get := func(token string) int {
		return do(t, h, http.MethodGet, "/api/projects", nil, withBearer(token)).Code
	}
	if get(forever.Token) != http.StatusOK || get(short.Token) != http.StatusOK {
		t.Fatal("発行したトークンで API を呼べない")
	}
	// 接頭辞を除いた値や、Cookie に入れた値では通らない。
	if get(strings.TrimPrefix(forever.Token, auth.APITokenPrefix)) != http.StatusUnauthorized {
		t.Fatal("接頭辞の無い値で通った")
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withCookie(forever.Token)); w.Code != http.StatusUnauthorized {
		t.Fatal("API トークンを Cookie に入れて通った")
	}

	// 一覧に、値そのものは出ない。
	w := do(t, h, http.MethodGet, "/api/me/tokens", nil, withCookie(testToken))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"cli"`) || strings.Contains(w.Body.String(), forever.Token) || strings.Contains(w.Body.String(), `"token"`) {
		t.Fatalf("list: status = %d, body = %s", w.Code, w.Body)
	}
	if _, _, err := s.Store.APITokenByHash(t.Context(), forever.Token); err == nil {
		t.Fatal("トークンの値を、ハッシュにせずに保存している")
	}

	// 期限を過ぎたら使えない。
	now = now.Add(25 * time.Hour)
	if get(short.Token) != http.StatusUnauthorized || get(forever.Token) != http.StatusOK {
		t.Fatal("期限の扱いが違う")
	}

	// 失効。ほかの利用者のトークンは失効させられない。
	const otherToken = "1111111111111111111111111111111111111111111111111111111111111111"
	addTestUser(t, s, store.DefaultOrganizationID, "other", store.RoleAdmin, otherToken)
	del := func(id int64, cookie string) int {
		return do(t, h, http.MethodDelete, "/api/me/tokens/"+itoa(id), nil, withCookie(cookie), withOrigin(testOrig)).Code
	}
	if del(forever.ID, otherToken) != http.StatusNotFound || get(forever.Token) != http.StatusOK {
		t.Fatal("ほかの利用者のトークンを失効させられた")
	}
	if del(forever.ID, testToken) != http.StatusNoContent || get(forever.Token) != http.StatusUnauthorized {
		t.Fatal("失効させたトークンが使える")
	}
	if del(forever.ID, testToken) != http.StatusNotFound {
		t.Fatal("2回目の失効が 404 にならない")
	}
}

// TestOrganizationIsolation は、ほかの組織のプロジェクト、スキャン、検出結果、文書、構成図に、
// ID を書き換えても届かないことを確かめる（要件定義書 v4 13章 Phase 4 の受入基準）。
func TestOrganizationIsolation(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	// 既定の組織（testUser）のデータ。
	p, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "secret-project"})
	if err != nil {
		t.Fatal(err)
	}
	runID, err := s.Store.CreateScanRun(ctx, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.InsertFindings(ctx, []store.Finding{
		{ScanRunID: runID, ProjectID: p.ID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1, Fingerprint: "fp"},
	}); err != nil {
		t.Fatal(err)
	}
	doc, err := s.Store.CreateDocument(ctx, store.Document{ProjectID: p.ID, Name: "spec.md", Format: "md", Body: "secret-document"})
	if err != nil {
		t.Fatal(err)
	}
	// ほかの組織の利用者。
	org2, err := s.Store.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	const outsider = "2222222222222222222222222222222222222222222222222222222222222222"
	addTestUser(t, s, org2.ID, "outsider", store.RoleAdmin, outsider)

	pid, rid, did := itoa(p.ID), itoa(runID), itoa(doc.ID)
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/projects/" + pid},
		{http.MethodPut, "/api/projects/" + pid},
		{http.MethodDelete, "/api/projects/" + pid},
		{http.MethodGet, "/api/projects/" + pid + "/scan-scope"},
		{http.MethodPut, "/api/projects/" + pid + "/scan-scope"},
		{http.MethodGet, "/api/projects/" + pid + "/uploads"},
		{http.MethodPost, "/api/projects/" + pid + "/uploads"},
		{http.MethodDelete, "/api/projects/" + pid + "/uploads/1"},
		{http.MethodGet, "/api/projects/" + pid + "/scans"},
		{http.MethodPost, "/api/projects/" + pid + "/scans"},
		{http.MethodPost, "/api/projects/" + pid + "/recheck"},
		{http.MethodGet, "/api/projects/" + pid + "/diagram"},
		{http.MethodPost, "/api/projects/" + pid + "/diagram"},
		{http.MethodDelete, "/api/projects/" + pid + "/diagram"},
		{http.MethodGet, "/api/projects/" + pid + "/diagram/candidates"},
		{http.MethodPost, "/api/projects/" + pid + "/diagram/upload"},
		{http.MethodGet, "/api/projects/" + pid + "/diagram/download"},
		{http.MethodPost, "/api/projects/" + pid + "/diagram/image"},
		{http.MethodGet, "/api/projects/" + pid + "/diagram/image"},
		{http.MethodGet, "/api/projects/" + pid + "/documents"},
		{http.MethodPost, "/api/projects/" + pid + "/documents"},
		{http.MethodGet, "/api/projects/" + pid + "/documents/" + did},
		{http.MethodPut, "/api/projects/" + pid + "/documents/" + did},
		{http.MethodDelete, "/api/projects/" + pid + "/documents/" + did},
		{http.MethodGet, "/api/scans/" + rid},
		{http.MethodPost, "/api/scans/" + rid + "/retry"},
		{http.MethodGet, "/api/scans/" + rid + "/findings"},
		{http.MethodGet, "/api/scans/" + rid + "/missing"},
		{http.MethodGet, "/api/scans/" + rid + "/diff"},
		{http.MethodGet, "/api/scans/" + rid + "/report"},
		{http.MethodPost, "/api/scans/" + rid + "/analyses"},
		{http.MethodGet, "/api/scans/" + rid + "/analyses/counts"},
		{http.MethodPost, "/api/scans/" + rid + "/judgements"},
		{http.MethodGet, "/api/scans/" + rid + "/judgements/counts"},
		{http.MethodGet, "/api/findings/1/track"},
		{http.MethodPut, "/api/findings/1/track"},
		{http.MethodGet, "/api/findings/1/analyses"},
		{http.MethodPost, "/api/findings/1/analyses"},
		{http.MethodGet, "/api/findings/1/judgements"},
		{http.MethodPost, "/api/findings/1/judgements"},
	}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			// まず、持ち主の組織の利用者には届く経路であること（経路の書き間違いで 404 になっていないこと）を確かめる。
			if rt.method == http.MethodGet {
				if w := do(t, h, rt.method, rt.path, nil, withCookie(testToken)); w.Code == http.StatusNotFound && !strings.Contains(rt.path, "/diagram") {
					t.Fatalf("持ち主にも届かない: %s", w.Body)
				}
			}
			for name, opts := range map[string][]reqOpt{
				"Cookie": browser(withCookie(outsider)),
				"Bearer": {withBearer(outsider), withJSON()},
			} {
				w := do(t, h, rt.method, rt.path, strings.NewReader(`{"name":"renamed","status":"fixed"}`), opts...)
				if w.Code != http.StatusNotFound {
					t.Fatalf("%s: ほかの組織から届いた: status = %d, body = %s", name, w.Code, w.Body)
				}
				if strings.Contains(w.Body.String(), "secret") {
					t.Fatalf("%s: 応答にほかの組織のデータが入っている: %s", name, w.Body)
				}
			}
		})
	}
	// ほかの組織からの要求で、何も変わっていない。
	if got, err := s.Store.GetProject(ctx, p.ID); err != nil || got.Name != "secret-project" {
		t.Fatalf("プロジェクトが変わった: %+v, %v", got, err)
	}
	if _, err := s.Store.GetDocument(ctx, p.ID, doc.ID); err != nil {
		t.Fatalf("文書が消えた: %v", err)
	}
	// 一覧にも出ない。作ったプロジェクトは、自分の組織に入る。
	w := do(t, h, http.MethodGet, "/api/projects", nil, withCookie(outsider))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"total":0`) || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("ほかの組織の一覧: %s", w.Body)
	}
	w = do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"theirs"}`), browser(withCookie(outsider))...)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if list, total, err := s.Store.ListProjects(ctx, org2.ID, 0, 10); err != nil || total != 1 || list[0].Name != "theirs" {
		t.Fatalf("org2 の一覧: %+v, %v", list, err)
	}
	w = do(t, h, http.MethodGet, "/api/projects", nil, withCookie(testToken))
	if !strings.Contains(w.Body.String(), `"total":1`) || strings.Contains(w.Body.String(), "theirs") {
		t.Fatalf("既定の組織の一覧に、ほかの組織のプロジェクトが出た: %s", w.Body)
	}
}

// TestTrackActor は、検出結果の変更履歴に、誰の操作かが残ることを確かめる。
func TestTrackActor(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	p, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	runID, err := s.Store.CreateScanRun(ctx, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.InsertFindings(ctx, []store.Finding{
		{ScanRunID: runID, ProjectID: p.ID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1, Fingerprint: "fp"},
	}); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, http.MethodPut, "/api/findings/1/track", strings.NewReader(`{"status":"in_progress"}`), browser(withCookie(testToken))...)
	if w.Code != http.StatusOK {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	w = do(t, h, http.MethodGet, "/api/findings/1/track", nil, withCookie(testToken))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"`+testUser+`"`) {
		t.Fatalf("変更履歴に利用者が無い: %s", w.Body)
	}
}
