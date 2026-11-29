package server

import (
	"net/http"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// ロールによる操作の制限（Issue #80。要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
//
//   - 閲覧者: 見るだけ（レポートの出力を含む）
//   - メンバー: プロジェクトの作成と変更、取り込み、スキャン、ステータス・例外・優先度の変更、文書、構成図、AI 解析の実行
//   - 管理者: それに加えて、プロジェクトの削除、設定の変更、利用者の管理
//
// 細かい権限の設定（操作を1つずつ許可する仕組み）は作らない。

// roleAny は、ロールを問わない経路に指定する（ログイン、自分のアカウントの操作）。
// ログインが要るかどうかは requireAuth が決める。
const roleAny = ""

// roleRank は、ロールの強さ。大きいほど、できる操作が多い。DB に知らない値が入っていたら 0（roleAny の経路しか通らない）。
var roleRank = map[string]int{
	store.RoleViewer: 1,
	store.RoleMember: 2,
	store.RoleAdmin:  3,
}

// routeInfo は、登録した API の経路と、必要なロール。
type routeInfo struct {
	Pattern string // "GET /api/projects/{id}" の形
	MinRole string // roleAny、store.RoleViewer、store.RoleMember、store.RoleAdmin
}

// router は API の経路を登録する。経路ごとに、必要なロールを必ず指定させる。
// ロールを指定せずに経路を足せないようにして、確認の漏れを防ぐ（要件定義書 v4「認可・権限管理」: 確認は共通の仕組みで行う）。
type router struct {
	s      *Server
	mux    *http.ServeMux
	routes []routeInfo
}

// handle は経路を登録する。minRole より弱いロールの利用者には 403 を返す。
func (rt *router) handle(pattern, minRole string, h http.HandlerFunc) {
	rt.routes = append(rt.routes, routeInfo{Pattern: pattern, MinRole: minRole})
	if minRole == roleAny {
		rt.mux.HandleFunc(pattern, h)
		return
	}
	need := roleRank[minRole]
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		if roleRank[id.User.Role] < need {
			writeError(w, r, http.StatusForbidden, "forbidden", "この操作をする権限がありません（"+roleLabel(minRole)+"の権限が要ります）")
			return
		}
		h(w, r)
	})
}

// roleLabel は、ロールの表示名を返す。
func roleLabel(role string) string {
	switch role {
	case store.RoleAdmin:
		return "管理者"
	case store.RoleMember:
		return "メンバー"
	case store.RoleViewer:
		return "閲覧者"
	}
	return role
}

// validRole は、role が決まった3つのロールのどれかなら true を返す。
func validRole(role string) bool {
	return roleRank[role] > 0
}
