package server

import (
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 監査ログを見る（Issue #332。2026-12-02 に利用者と合意）。
// 管理者だけが、ログインしている組織の監査ログを見られる。見たこと自体は監査ログに残さない。
// 監査ログには、ほかの利用者の操作も入るので、メンバーと閲覧者には見せない。
// API トークンからは読ませない（管理者のトークンが漏れても、利用者の操作の履歴を引き出させないため。CLI は作らない）。

func (s *Server) routesAudit(api *router) {
	api.handle("GET /api/audit-logs", store.RoleAdmin, s.sessionOnly(s.listAuditLogs))
}

// auditActionPattern は、操作の名前か、その先頭（"auth." のように . で終わるもの）。
var auditActionPattern = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)*\.?$`)

const maxAuditActionLen = 64

// listAuditLogs は、監査ログを新しい順に返す。
// 絞り込み: from と to（RFC 3339 の時刻。from 以上、to 未満）、action（操作の名前か、その先頭）、userId（利用者の番号）。
func (s *Server) listAuditLogs(w http.ResponseWriter, r *http.Request) {
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	f, msg := parseAuditFilter(r)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	items, total, err := s.Store.ListAuditLogs(r.Context(), organizationID(r), f, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// parseAuditFilter は絞り込みの値を確かめる。不正なら、利用者に見せる理由を返す。入力の値はそのまま返さない。
func parseAuditFilter(r *http.Request) (store.AuditFilter, string) {
	q := r.URL.Query()
	var f store.AuditFilter
	for _, p := range []struct {
		key string
		dst **time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		v := q.Get(p.key)
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return store.AuditFilter{}, p.key + " は RFC 3339 の時刻（例: 2026-12-01T00:00:00Z）にしてください"
		}
		*p.dst = &t
	}
	if f.From != nil && f.To != nil && !f.From.Before(*f.To) {
		return store.AuditFilter{}, "from は to より前にしてください"
	}
	if v := q.Get("action"); v != "" {
		if len(v) > maxAuditActionLen || !auditActionPattern.MatchString(v) {
			return store.AuditFilter{}, "action は操作の名前（auth.login）か、その先頭（auth.）にしてください"
		}
		f.ActionPrefix = v
	}
	if v := q.Get("userId"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return store.AuditFilter{}, "userId が不正です"
		}
		f.UserID = n
	}
	return f, ""
}
