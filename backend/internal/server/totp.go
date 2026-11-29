package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"rsc.io/qr"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 多要素認証（TOTP。Issue #81。要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
// 全員に必須にはせず、利用者が自分で有効にする。有効にした利用者は、ログインで、パスワードのあとに
// 認証アプリのコード（または復旧コード）を求められる。

func (s *Server) routesTOTP(api *router) {
	// 登録と解除は、画面のセッションでログインしているときだけ通す。いまのパスワードも確かめる
	// （開いたままの画面や、盗まれたセッションから、勝手に登録や解除をされないように）。
	api.handle("POST /api/me/totp", roleAny, s.sessionOnly(s.startTOTP))
	api.handle("POST /api/me/totp/confirm", roleAny, s.sessionOnly(s.confirmTOTP))
	api.handle("POST /api/me/totp/disable", roleAny, s.sessionOnly(s.disableTOTP))
	api.handle("DELETE /api/users/{userId}/totp", store.RoleAdmin, s.sessionOnly(s.resetUserTOTP))
}

// totpSecret は、利用者の TOTP のキーを復号して返す。
func (s *Server) totpSecret(u store.User) ([]byte, error) {
	if u.TOTPSecret == "" {
		return nil, errors.New("TOTP のキーがありません")
	}
	return auth.Open(s.SecretKey, u.TOTPSecret, auth.TOTPContext(u.ID))
}

type passwordOnlyReq struct {
	Password string `json:"password"`
}

// confirmPassword は、いまのパスワードを確かめる。違えばエラーを書いて false を返す。
// 総当たりは、ログインと同じ回数で止める。
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, u store.User, password string) bool {
	if s.throttled(w, r, u.Username) {
		return false
	}
	if !auth.VerifyPassword(u.PasswordHash, password) {
		s.Throttle.Fail(u.Username)
		writeError(w, r, http.StatusBadRequest, "wrong_password", "いまのパスワードが違います")
		return false
	}
	s.Throttle.Reset(u.Username)
	return true
}

// totpSetup は、登録の画面に出す値。Secret と URI を返すのは、登録を始めたときだけ。
type totpSetup struct {
	// Secret は、認証アプリに手で入力するキー（base32）。
	Secret string `json:"secret"`
	// URI は、QR コードの中身。
	URI string `json:"uri"`
	// QR は、QR コードの画像（PNG の data URI）。
	QR string `json:"qr"`
}

// startTOTP は、TOTP の登録を始める。キーを作り、QR コードとキーを返す。
// コードを1回確かめる（confirmTOTP）まで、有効にはならない。
func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	var req passwordOnlyReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if id.User.TOTPEnabled {
		writeError(w, r, http.StatusConflict, "totp_enabled", "多要素認証は、すでに有効です。登録し直すときは、先に解除してください")
		return
	}
	if !s.confirmPassword(w, r, id.User, req.Password) {
		return
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	sealed, err := auth.Seal(s.SecretKey, secret, auth.TOTPContext(id.User.ID))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.Store.SetTOTPPending(r.Context(), id.User.ID, sealed); errors.Is(err, store.ErrTOTPEnabled) {
		writeError(w, r, http.StatusConflict, "totp_enabled", "多要素認証は、すでに有効です。登録し直すときは、先に解除してください")
		return
	} else if err != nil {
		s.internalError(w, r, err)
		return
	}
	uri := auth.TOTPURI(secret, id.User.Username)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, totpSetup{
		Secret: auth.EncodeTOTPSecret(secret),
		URI:    uri,
		QR:     "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
	})
}

type totpCodeReq struct {
	Code string `json:"code"`
}

// recoveryCodesResponse は、発行した復旧コード。値を返すのは、このときだけ。
type recoveryCodesResponse struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

// confirmTOTP は、認証アプリのコードを1回確かめて、TOTP を有効にする。復旧コードを発行して返す。
func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	var req totpCodeReq
	if !decodeJSON(w, r, &req) {
		return
	}
	u := id.User
	if u.TOTPEnabled {
		writeError(w, r, http.StatusConflict, "totp_enabled", "多要素認証は、すでに有効です")
		return
	}
	if u.TOTPSecret == "" {
		writeError(w, r, http.StatusConflict, "totp_not_started", "先に、登録を始めてください")
		return
	}
	if s.throttled(w, r, u.Username) {
		return
	}
	secret, err := s.totpSecret(u)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	step, ok := auth.VerifyTOTP(secret, strings.TrimSpace(req.Code), s.now(), u.TOTPLastStep)
	if !ok {
		s.Throttle.Fail(u.Username)
		writeError(w, r, http.StatusBadRequest, "wrong_code", "コードが違います。認証アプリに表示されている、いまの6桁のコードを入力してください")
		return
	}
	codes, err := auth.NewRecoveryCodes()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	if err := s.Store.EnableTOTP(r.Context(), u.ID, step, hashes); errors.Is(err, store.ErrTOTPEnabled) {
		writeError(w, r, http.StatusConflict, "totp_enabled", "多要素認証は、すでに有効です")
		return
	} else if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "totp.enable", "user", u.ID, "")
	writeJSON(w, http.StatusOK, recoveryCodesResponse{RecoveryCodes: codes})
}

// disableTOTP は、自分の TOTP を解除する。登録の途中のキーも消す。
func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request) {
	id, _ := identityFrom(r.Context())
	var req passwordOnlyReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if !s.confirmPassword(w, r, id.User, req.Password) {
		return
	}
	if err := s.Store.DisableTOTP(r.Context(), id.User.ID); s.storeError(w, r, err) {
		return
	}
	if id.User.TOTPEnabled {
		s.audit(r, "totp.disable", "user", id.User.ID, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

// resetUserTOTP は、管理者が、ほかの利用者の TOTP を解除する（認証アプリも復旧コードも失くしたとき）。
// その利用者のセッションは、そのまま残す（パスワードは変わっていない）。
func (s *Server) resetUserTOTP(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	u, err := s.Store.GetUserIn(r.Context(), organizationID(r), id)
	if s.userError(w, r, err) {
		return
	}
	if err := s.Store.DisableTOTP(r.Context(), u.ID); s.storeError(w, r, err) {
		return
	}
	if u.TOTPEnabled {
		s.audit(r, "user.totp_reset", "user", u.ID, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

// 2つ目の要素の確認の結果。
const (
	secondFactorOK       = iota // 通った（TOTP が無効な利用者も含む）
	secondFactorRequired        // コードが要るが、送られていない
	secondFactorFailed          // コードが違う
)

// checkSecondFactor は、パスワードが合った利用者の、2つ目の要素（認証アプリのコードか復旧コード）を確かめる。
// 復旧コードで通ったときは usedRecovery が true。
func (s *Server) checkSecondFactor(r *http.Request, u store.User, code string) (result int, usedRecovery bool, err error) {
	if !u.TOTPEnabled {
		return secondFactorOK, false, nil
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return secondFactorRequired, false, nil
	}
	if auth.IsTOTPCode(code) {
		secret, err := s.totpSecret(u)
		if err != nil {
			return secondFactorFailed, false, err
		}
		step, ok := auth.VerifyTOTP(secret, code, s.now(), u.TOTPLastStep)
		if !ok {
			return secondFactorFailed, false, nil
		}
		// 同じコードが、同時に来た2つの要求の両方で通らないよう、DB で確かめてから通す。
		advanced, err := s.Store.AdvanceTOTPStep(r.Context(), u.ID, step)
		if err != nil || !advanced {
			return secondFactorFailed, false, err
		}
		return secondFactorOK, false, nil
	}
	if auth.NormalizeRecoveryCode(code) == "" {
		return secondFactorFailed, false, nil
	}
	used, err := s.Store.UseRecoveryCode(r.Context(), u.ID, auth.HashRecoveryCode(code))
	if err != nil || !used {
		return secondFactorFailed, false, err
	}
	return secondFactorOK, true, nil
}
