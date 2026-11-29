package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 利用者の管理（Issue #80。要件定義書 v4「管理画面の有無」、15章「Phase 4 の着手時に決めたこと」）。
// 管理者だけが使える。メールの送信は持たないので、利用者の追加とパスワードの再設定では、
// 仮のパスワードを管理者に1回だけ表示し、管理者が本人に渡す。本人は、最初のログインで変える。

func (s *Server) routesUsers(api *router) {
	// API トークンからは、利用者を管理させない（管理者のトークンが漏れても、アカウントを作ったり乗っ取ったりできないように）。
	api.handle("GET /api/users", store.RoleAdmin, s.listUsers)
	api.handle("POST /api/users", store.RoleAdmin, s.sessionOnly(s.createUser))
	api.handle("PUT /api/users/{userId}", store.RoleAdmin, s.sessionOnly(s.updateUser))
	api.handle("POST /api/users/{userId}/password", store.RoleAdmin, s.sessionOnly(s.resetUserPassword))
	api.handle("DELETE /api/users/{userId}", store.RoleAdmin, s.sessionOnly(s.deleteUser))
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListUsers(r.Context(), organizationID(r))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, len(items), 0, len(items))
}

type createUserReq struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

// userWithPassword は、作った（またはパスワードを再設定した）利用者と、仮のパスワード。
// 仮のパスワードを返すのは、このときだけ。
type userWithPassword struct {
	store.User
	TemporaryPassword string `json:"temporaryPassword"`
}

// createUser は利用者を作り、仮のパスワードを返す。パスワードは管理者に決めさせず、サーバーが作る。
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var req createUserReq
	if !decodeJSON(w, r, &req) {
		return
	}
	username := auth.NormalizeUsername(req.Username)
	if msg := auth.ValidateUsername(username); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if !validRole(req.Role) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "role は admin、member、viewer のいずれかです")
		return
	}
	password, hash, ok := s.temporaryPassword(w, r)
	if !ok {
		return
	}
	u, err := s.Store.CreateUser(r.Context(), organizationID(r), username, hash, req.Role, true)
	if errors.Is(err, store.ErrUsernameTaken) {
		writeError(w, r, http.StatusConflict, "username_taken", "このメールアドレスは使われています")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	// 監査ログには、メールアドレスを残さない（個人情報のため。利用者の番号から引ける）。
	s.audit(r, "user.create", "user", u.ID, "role="+u.Role)
	writeJSON(w, http.StatusCreated, userWithPassword{User: u, TemporaryPassword: password})
}

// temporaryPassword は、仮のパスワードと、そのハッシュを作る。失敗したらエラーを書いて false を返す。
func (s *Server) temporaryPassword(w http.ResponseWriter, r *http.Request) (password, hash string, ok bool) {
	password, err := auth.GeneratePassword()
	if err == nil {
		hash, err = auth.HashPassword(password)
	}
	if err != nil {
		s.internalError(w, r, err)
		return "", "", false
	}
	return password, hash, true
}

func userID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("userId"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "利用者の ID が不正です")
		return 0, false
	}
	return id, true
}

// updateUserReq は、ロールと、停止しているかどうか。両方を送る。
type updateUserReq struct {
	Role     string `json:"role"`
	Disabled *bool  `json:"disabled"`
}

// updateUser は、利用者のロールと、停止しているかどうかを変える。変わったら、その利用者のセッションは失効する。
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	var req updateUserReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validRole(req.Role) || req.Disabled == nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "role（admin、member、viewer）と disabled（true、false）を指定してください")
		return
	}
	me, _ := identityFrom(r.Context())
	if id == me.User.ID && *req.Disabled {
		writeError(w, r, http.StatusConflict, "self_change", "自分のアカウントは停止できません")
		return
	}
	u, changed, err := s.Store.UpdateUser(r.Context(), organizationID(r), id, req.Role, *req.Disabled)
	if s.userError(w, r, err) {
		return
	}
	if len(changed) > 0 {
		var detail []string
		for _, c := range changed {
			switch c {
			case "role":
				detail = append(detail, "role="+u.Role)
			case "disabled":
				detail = append(detail, "disabled="+strconv.FormatBool(u.Disabled))
			}
		}
		s.audit(r, "user.update", "user", u.ID, strings.Join(detail, ","))
	}
	writeJSON(w, http.StatusOK, u)
}

// resetUserPassword は、利用者のパスワードを仮のものに戻して返す。その利用者のセッションは失効し、
// 次のログインで、新しいパスワードへの変更を求める。
func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	u, err := s.Store.GetUserIn(r.Context(), organizationID(r), id)
	if s.userError(w, r, err) {
		return
	}
	password, hash, ok := s.temporaryPassword(w, r)
	if !ok {
		return
	}
	// 自分のパスワードを再設定したときも、いまのセッションを残さない（仮のパスワードでログインし直す）。
	if err := s.Store.SetPassword(r.Context(), u.ID, hash, true, 0); s.userError(w, r, err) {
		return
	}
	// ログインの失敗が続いて待たされていたら、解く（本人が正しいパスワードを受け取ったので）。
	s.Throttle.Reset(u.Username)
	s.audit(r, "user.password_reset", "user", u.ID, "")
	u.MustChangePassword = true
	writeJSON(w, http.StatusOK, userWithPassword{User: u, TemporaryPassword: password})
}

// deleteUser は利用者を消す。その利用者が作ったプロジェクトと結果は、組織に残る。
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	me, _ := identityFrom(r.Context())
	if id == me.User.ID {
		writeError(w, r, http.StatusConflict, "self_change", "自分のアカウントは削除できません")
		return
	}
	if err := s.Store.DeleteUser(r.Context(), organizationID(r), id); s.userError(w, r, err) {
		return
	}
	s.audit(r, "user.delete", "user", id, "")
	w.WriteHeader(http.StatusNoContent)
}

// userError は、利用者の管理のエラーを返す。エラーを書いたら true。
func (s *Server) userError(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, store.ErrLastAdmin) {
		writeError(w, r, http.StatusConflict, "last_admin", err.Error())
		return true
	}
	return s.storeError(w, r, err)
}
