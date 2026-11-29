package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// TestTOTP は、多要素認証（TOTP）の登録、ログイン、復旧コード、解除を確かめる（Issue #81）。
func TestTOTP(t *testing.T) {
	s := newBareTestServer(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	s.Throttle = auth.NewThrottleWithClock(func() time.Time { return now })
	h := s.Handler()
	u := addPasswordUser(t, s, store.DefaultOrganizationID, "kenzo", testPassword, false)
	c := login(t, h, "kenzo", testPassword)
	mine := browser(withCookie(c))

	post := func(path, body string, opts []reqOpt) *httptest.ResponseRecorder {
		return do(t, h, http.MethodPost, path, strings.NewReader(body), opts...)
	}
	pw := func(p string) string {
		b, _ := json.Marshal(map[string]string{"password": p})
		return string(b)
	}
	tryLogin := func(password, code string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"username": "kenzo", "password": password, "code": code})
		return post("/api/auth/login", string(b), browser())
	}
	me := func() string {
		return do(t, h, http.MethodGet, "/api/me", nil, withCookie(c)).Body.String()
	}

	// --- 登録を始める ---
	const bearer = "vln_00000000000000000000000000000000000000000000000000000000000000cc"
	if _, err := s.Store.CreateAPIToken(t.Context(), u.ID, "cli", auth.HashToken(bearer), nil); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		body     string
		opts     []reqOpt
		want     int
		wantBody string
	}{
		{"ログインなし", pw(testPassword), browser(), http.StatusUnauthorized, "unauthorized"},
		{"API トークンからは登録できない", pw(testPassword), []reqOpt{withBearer(bearer), withJSON()}, http.StatusForbidden, "session_required"},
		{"パスワードが違う", pw("wrong-password-000"), mine, http.StatusBadRequest, "wrong_password"},
	} {
		if w := post("/api/me/totp", tt.body, tt.opts); w.Code != tt.want || !strings.Contains(w.Body.String(), tt.wantBody) {
			t.Fatalf("%s: status = %d, body = %s", tt.name, w.Code, w.Body)
		}
	}
	if w := post("/api/me/totp/confirm", `{"code":"123456"}`, mine); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "totp_not_started") {
		t.Fatalf("登録を始める前の確認: %d %s", w.Code, w.Body)
	}
	w := post("/api/me/totp", pw(testPassword), mine)
	var setup struct{ Secret, URI, QR string }
	if err := json.Unmarshal(w.Body.Bytes(), &setup); err != nil || w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if len(setup.Secret) != 32 || !strings.HasPrefix(setup.URI, "otpauth://totp/vulnora:kenzo?") || !strings.Contains(setup.URI, "secret="+setup.Secret) ||
		!strings.HasPrefix(setup.QR, "data:image/png;base64,iVBOR") {
		t.Fatalf("登録の値が不正: %+v", setup)
	}
	secret, err := auth.DecodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	// DB には、暗号化した値だけを置く。
	got, err := s.Store.GetUser(t.Context(), u.ID)
	if err != nil || !strings.HasPrefix(got.TOTPSecret, "v1:") || strings.Contains(got.TOTPSecret, setup.Secret) || got.TOTPEnabled {
		t.Fatalf("保存した値: %q, enabled = %v, err = %v", got.TOTPSecret, got.TOTPEnabled, err)
	}
	// 確認するまでは有効にならない（コードなしでログインできる）。応答に、キーは出ない。
	if w := tryLogin(testPassword, ""); w.Code != http.StatusOK {
		t.Fatalf("確認の前なのに、コードを求められた: %d %s", w.Code, w.Body)
	}
	if body := me(); !strings.Contains(body, `"totpEnabled":false`) || strings.Contains(body, setup.Secret) || strings.Contains(body, "v1:") {
		t.Fatalf("me: %s", body)
	}

	// --- 確認して有効にする ---
	if w := post("/api/me/totp/confirm", `{"code":"000000"}`, mine); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "wrong_code") {
		t.Fatalf("違うコードでの確認: %d %s", w.Code, w.Body)
	}
	confirmCode := auth.TOTPCode(secret, now)
	w = post("/api/me/totp/confirm", `{"code":" `+confirmCode+` "}`, mine)
	var issued struct{ RecoveryCodes []string }
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || w.Code != http.StatusOK || len(issued.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	if body := me(); !strings.Contains(body, `"totpEnabled":true`) || !strings.Contains(body, `"recoveryCodesLeft":10`) {
		t.Fatalf("me: %s", body)
	}
	// 有効なキーは、登録し直しで差し替えられない。
	if w := post("/api/me/totp", pw(testPassword), mine); w.Code != http.StatusConflict {
		t.Fatalf("有効なのに登録し直せた: %d", w.Code)
	}
	if w := post("/api/me/totp/confirm", `{"code":"`+confirmCode+`"}`, mine); w.Code != http.StatusConflict {
		t.Fatalf("有効なのに確認し直せた: %d", w.Code)
	}

	// --- ログイン ---
	expect := func(name string, w *httptest.ResponseRecorder, wantStatus int, wantCode string) {
		t.Helper()
		if w.Code != wantStatus || (wantCode != "" && !strings.Contains(w.Body.String(), `"code":"`+wantCode+`"`)) {
			t.Fatalf("%s: status = %d, body = %s", name, w.Code, w.Body)
		}
		if (sessionCookie(w) != nil) != (wantStatus == http.StatusOK) {
			t.Fatalf("%s: Cookie の有無が違う", name)
		}
	}
	expect("コードなし", tryLogin(testPassword, ""), http.StatusUnauthorized, "totp_required")
	expect("パスワードが違えば、コードが正しくても、パスワードの誤りとして返す", tryLogin("wrong-password-000", auth.TOTPCode(secret, now)), http.StatusUnauthorized, "login_failed")
	expect("違うコード", tryLogin(testPassword, "000000"), http.StatusUnauthorized, "totp_failed")
	expect("確認に使ったコードの使い回し", tryLogin(testPassword, confirmCode), http.StatusUnauthorized, "totp_failed")
	now = now.Add(30 * time.Second)
	code := auth.TOTPCode(secret, now)
	expect("次のコード", tryLogin(testPassword, code), http.StatusOK, "")
	expect("同じコードの使い回し", tryLogin(testPassword, code), http.StatusUnauthorized, "totp_failed")
	expect("古すぎるコード", tryLogin(testPassword, auth.TOTPCode(secret, now.Add(-5*time.Minute))), http.StatusUnauthorized, "totp_failed")

	// --- 復旧コード ---
	rc := issued.RecoveryCodes[0]
	expect("でたらめな復旧コード", tryLogin(testPassword, "aaaa-bbbb-cccc-dddd"), http.StatusUnauthorized, "totp_failed")
	expect("復旧コード（大文字、区切りなし）", tryLogin(testPassword, strings.ToUpper(strings.ReplaceAll(rc, "-", ""))), http.StatusOK, "")
	expect("同じ復旧コードの2回目", tryLogin(testPassword, rc), http.StatusUnauthorized, "totp_failed")
	if body := me(); !strings.Contains(body, `"recoveryCodesLeft":9`) {
		t.Fatalf("復旧コードの残り: %s", body)
	}
	// DB には、復旧コードそのものを置かない。
	if used, err := s.Store.UseRecoveryCode(t.Context(), u.ID, issued.RecoveryCodes[1]); err != nil || used {
		t.Fatalf("復旧コードを、ハッシュにせずに保存している: %v, %v", used, err)
	}

	// --- コードの総当たりも、失敗が続いたら待たせる ---
	// ここまでに、成功のあとで失敗が1回ある（使用済みの復旧コード）。あと4回で5回になる。
	for range 4 {
		tryLogin(testPassword, "000000")
	}
	now = now.Add(30 * time.Second)
	expect("失敗が続いたあとは、正しいコードでも待たされる", tryLogin(testPassword, auth.TOTPCode(secret, now)), http.StatusTooManyRequests, "too_many_attempts")
	now = now.Add(16 * time.Minute)
	expect("待ち時間のあと", tryLogin(testPassword, auth.TOTPCode(secret, now)), http.StatusOK, "")

	// --- 解除 ---
	if w := post("/api/me/totp/disable", pw("wrong-password-000"), mine); w.Code != http.StatusBadRequest {
		t.Fatalf("違うパスワードで解除できた: %d", w.Code)
	}
	if w := post("/api/me/totp/disable", pw(testPassword), []reqOpt{withBearer(bearer), withJSON()}); w.Code != http.StatusForbidden {
		t.Fatalf("API トークンから解除できた: %d", w.Code)
	}
	if w := post("/api/me/totp/disable", pw(testPassword), mine); w.Code != http.StatusNoContent {
		t.Fatalf("解除: %d %s", w.Code, w.Body)
	}
	expect("解除のあとは、コードなしでログインできる", tryLogin(testPassword, ""), http.StatusOK, "")
	if got, _ := s.Store.GetUser(t.Context(), u.ID); got.TOTPEnabled || got.TOTPSecret != "" {
		t.Fatalf("解除のあともキーが残っている: %+v", got)
	}
	if n, _ := s.Store.CountRecoveryCodes(t.Context(), u.ID); n != 0 {
		t.Fatalf("解除のあとも復旧コードが残っている: %d", n)
	}
}

// TestTOTPAdminReset は、管理者が、ほかの利用者の多要素認証を解除できることを確かめる。
func TestTOTPAdminReset(t *testing.T) {
	s := newTestServer(t) // testUser は管理者
	now := time.Now()
	s.Now = func() time.Time { return now }
	h := s.Handler()
	u := addPasswordUser(t, s, store.DefaultOrganizationID, "mika", testPassword, false)
	// addPasswordUser は管理者を作るので、メンバーにしておく。
	if _, _, err := s.Store.UpdateUser(t.Context(), store.DefaultOrganizationID, u.ID, store.RoleMember, false); err != nil {
		t.Fatal(err)
	}
	c := login(t, h, "mika", testPassword)
	mine := browser(withCookie(c))

	// mika が多要素認証を有効にする。
	b, _ := json.Marshal(map[string]string{"password": testPassword})
	w := do(t, h, http.MethodPost, "/api/me/totp", strings.NewReader(string(b)), mine...)
	var setup struct{ Secret string }
	if err := json.Unmarshal(w.Body.Bytes(), &setup); err != nil || w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	secret, _ := auth.DecodeTOTPSecret(setup.Secret)
	if w := do(t, h, http.MethodPost, "/api/me/totp/confirm", strings.NewReader(`{"code":"`+auth.TOTPCode(secret, now)+`"}`), mine...); w.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	// 利用者の一覧で、有効かどうかが分かる。キーは出ない。
	w = do(t, h, http.MethodGet, "/api/users", nil, withCookie(testToken))
	if !strings.Contains(w.Body.String(), `"username":"mika"`) || !strings.Contains(w.Body.String(), `"totpEnabled":true`) || strings.Contains(w.Body.String(), "v1:") {
		t.Fatalf("list: %s", w.Body)
	}

	path := "/api/users/" + itoa(u.ID) + "/totp"
	// 本人（管理者でない）は、この経路では解除できない。ほかの組織の管理者からは届かない。
	if w := do(t, h, http.MethodDelete, path, nil, withCookie(c), withOrigin(testOrig)); w.Code != http.StatusForbidden {
		t.Fatalf("管理者でない利用者が解除できた: %d", w.Code)
	}
	org2, err := s.Store.CreateOrganization(t.Context(), "other")
	if err != nil {
		t.Fatal(err)
	}
	const outsider = "7777777777777777777777777777777777777777777777777777777777777777"
	addTestUser(t, s, org2.ID, "outsider", store.RoleAdmin, outsider)
	if w := do(t, h, http.MethodDelete, path, nil, withCookie(outsider), withOrigin(testOrig)); w.Code != http.StatusNotFound {
		t.Fatalf("ほかの組織の管理者が解除できた: %d", w.Code)
	}
	if w := do(t, h, http.MethodDelete, path, nil, withBearer(testToken)); w.Code != http.StatusForbidden {
		t.Fatalf("API トークンから解除できた: %d", w.Code)
	}
	if got, _ := s.Store.GetUser(t.Context(), u.ID); !got.TOTPEnabled {
		t.Fatal("拒否した要求で解除された")
	}

	// 管理者が解除すると、コードなしでログインできる。本人のセッションは残る。
	if w := do(t, h, http.MethodDelete, path, nil, withCookie(testToken), withOrigin(testOrig)); w.Code != http.StatusNoContent {
		t.Fatalf("管理者による解除: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(c)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"totpEnabled":false`) {
		t.Fatalf("解除のあとの本人: %d %s", w.Code, w.Body)
	}
	login(t, h, "mika", testPassword)
}
