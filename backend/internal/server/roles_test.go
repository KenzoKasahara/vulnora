package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

const (
	viewerToken = "3333333333333333333333333333333333333333333333333333333333333333"
	memberToken = "4444444444444444444444444444444444444444444444444444444444444444"
)

// seedFinding は、既定の組織にプロジェクト、スキャン、検出結果（どれも ID は 1）を作る。
func seedFinding(t *testing.T, s *Server) {
	t.Helper()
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
	// スキャンを終わった状態にする（レポートの出力と、プロジェクトの削除ができるように）。
	if err := s.Store.FinishScanRun(ctx, runID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
}

// concretePath は、経路のパターンの {…} を、実在する ID に置き換える。
func concretePath(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	for k, v := range map[string]string{
		"{id}": "1", "{uploadId}": "1", "{documentId}": "1", "{tokenId}": "1", "{userId}": "1", "{transmissionId}": "1",
		"{host}": "github.com", "{name}": "finding-analysis", "{provider}": "openai",
	} {
		path = strings.ReplaceAll(path, k, v)
	}
	return method, path
}

// TestRolesOnEveryRoute は、登録してあるすべての API で、ロールごとにできる操作が分かれていることを確かめる
// （要件定義書 v4 13章 Phase 4 の受入基準: 閲覧者は何も変えられない）。
// 経路の一覧は実際に登録したものから取るので、あとから足した API も、このテストを通る。
// update-db は①②とも CLI からだけ実行する（Issue #244）。Web の API から外部通信を起こせる経路を足さない。
func TestNoUpdateDBRoute(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	if len(s.routes) < 60 {
		t.Fatalf("経路の一覧が取れていない: %d 件", len(s.routes))
	}
	for _, rt := range s.routes {
		if strings.Contains(rt.Pattern, "update-db") || strings.Contains(rt.Pattern, "update_db") {
			t.Errorf("update-db を実行する経路がある: %s", rt.Pattern)
		}
	}
	// 管理者が画面のセッションで呼んでも、経路がないので 404 になる。
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		w := do(t, h, method, "/api/update-db", strings.NewReader(`{"confirm":true}`), browser(withCookie(testToken))...)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s /api/update-db: status = %d, want 404（body = %s）", method, w.Code, w.Body)
		}
	}
}

func TestRolesOnEveryRoute(t *testing.T) {
	s := newTestServer(t) // testToken は管理者
	h := s.Handler()
	seedFinding(t, s)
	addTestUser(t, s, store.DefaultOrganizationID, "viewer", store.RoleViewer, viewerToken)
	addTestUser(t, s, store.DefaultOrganizationID, "member", store.RoleMember, memberToken)
	if len(s.routes) < 60 {
		t.Fatalf("経路の一覧が取れていない: %d 件", len(s.routes))
	}

	var adminOnly []string
	for _, rt := range s.routes {
		method, path := concretePath(rt.Pattern)
		if strings.Contains(path, "{") {
			t.Fatalf("置き換えていない変数がある: %s", rt.Pattern)
		}
		self := strings.HasPrefix(path, "/api/auth/") || strings.HasPrefix(path, "/api/me")
		// 自分のアカウントの操作のほかは、ロールを必ず指定する。状態を変える API は、メンバー以上にする。
		switch {
		case self && rt.MinRole != roleAny:
			t.Errorf("%s: 自分のアカウントの操作にロールが付いている: %q", rt.Pattern, rt.MinRole)
		case !self && !validRole(rt.MinRole):
			t.Errorf("%s: ロールが指定されていない", rt.Pattern)
		case !self && method != http.MethodGet && rt.MinRole == store.RoleViewer:
			t.Errorf("%s: 状態を変える API を、閲覧者が呼べる", rt.Pattern)
		}
		if rt.MinRole == store.RoleAdmin {
			adminOnly = append(adminOnly, rt.Pattern)
		}
		if self {
			continue
		}
		// 権限の足りないロールでは 403 になり、何も実行されない。
		for _, u := range []struct{ role, token string }{{store.RoleViewer, viewerToken}, {store.RoleMember, memberToken}} {
			w := do(t, h, method, path, strings.NewReader(`{}`), browser(withCookie(u.token))...)
			denied := w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), `"code":"forbidden"`)
			if want := roleRank[u.role] < roleRank[rt.MinRole]; denied != want {
				t.Errorf("%s を %s で: 拒否 = %v, want %v（status = %d, body = %s）", rt.Pattern, u.role, denied, want, w.Code, w.Body)
			}
		}
	}

	// 管理者だけができる操作（プロジェクトの削除、設定の変更、利用者の管理）。
	want := []string{
		"DELETE /api/projects/{id}",
		"DELETE /api/settings/ai/external/api-key/{provider}",
		"DELETE /api/users/{userId}",
		"DELETE /api/users/{userId}/totp",
		"GET /api/audit-logs",
		"GET /api/users",
		"POST /api/prompts/{name}",
		"POST /api/users",
		"POST /api/users/{userId}/password",
		"PUT /api/projects/{id}/ai-policy",
		"PUT /api/settings/ai",
		"PUT /api/settings/ai/external",
		"PUT /api/settings/ai/external/api-key",
		"PUT /api/settings/priority",
		"PUT /api/users/{userId}",
	}
	sort.Strings(adminOnly)
	if !slices.Equal(adminOnly, want) {
		t.Errorf("管理者だけの API:\n got  %v\n want %v", adminOnly, want)
	}

	// 権限の足りない要求では、何も変わっていない。
	if p, err := s.Store.GetProject(t.Context(), 1); err != nil || p.Name != "p" {
		t.Fatalf("プロジェクトが変わった: %+v, %v", p, err)
	}
	if list, err := s.Store.ListUsers(t.Context(), store.DefaultOrganizationID); err != nil || len(list) != 3 {
		t.Fatalf("利用者が変わった: %+v, %v", list, err)
	}
}

// TestRoleAllowed は、ロールごとに、できるはずの操作ができることを確かめる。
func TestRoleAllowed(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	seedFinding(t, s)
	addTestUser(t, s, store.DefaultOrganizationID, "viewer", store.RoleViewer, viewerToken)
	addTestUser(t, s, store.DefaultOrganizationID, "member", store.RoleMember, memberToken)
	tests := []struct {
		name         string
		token        string
		method, path string
		body         string
		want         int
	}{
		{"閲覧者はプロジェクトを見られる", viewerToken, http.MethodGet, "/api/projects/1", "", http.StatusOK},
		{"閲覧者は検出結果を見られる", viewerToken, http.MethodGet, "/api/scans/1/findings", "", http.StatusOK},
		{"閲覧者はレポートを出力できる", viewerToken, http.MethodGet, "/api/scans/1/report", "", http.StatusOK},
		{"閲覧者は自分の情報を見られる", viewerToken, http.MethodGet, "/api/me", "", http.StatusOK},
		{"閲覧者はプロジェクトを作れない", viewerToken, http.MethodPost, "/api/projects", `{"name":"x"}`, http.StatusForbidden},
		{"閲覧者はステータスを変えられない", viewerToken, http.MethodPut, "/api/findings/1/track", `{"status":"in_progress"}`, http.StatusForbidden},
		{"メンバーはプロジェクトを作れる", memberToken, http.MethodPost, "/api/projects", `{"name":"x"}`, http.StatusCreated},
		{"メンバーはプロジェクトを変えられる", memberToken, http.MethodPut, "/api/projects/1", `{"name":"renamed"}`, http.StatusOK},
		{"メンバーはステータスを変えられる", memberToken, http.MethodPut, "/api/findings/1/track", `{"status":"in_progress"}`, http.StatusOK},
		{"メンバーは設定を変えられない", memberToken, http.MethodPut, "/api/settings/priority", `{"epssThreshold":0.5}`, http.StatusForbidden},
		{"メンバーは利用者の一覧を見られない", memberToken, http.MethodGet, "/api/users", "", http.StatusForbidden},
		{"メンバーはプロジェクトを削除できない", memberToken, http.MethodDelete, "/api/projects/1", "", http.StatusForbidden},
		{"管理者は利用者の一覧を見られる", testToken, http.MethodGet, "/api/users", "", http.StatusOK},
		{"管理者はプロジェクトを削除できる", testToken, http.MethodDelete, "/api/projects/1", "", http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(t, h, tt.method, tt.path, strings.NewReader(tt.body), browser(withCookie(tt.token))...)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
		})
	}
	// API トークンも、発行した利用者のロールで動く。
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"x"}`), withBearer(viewerToken), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("閲覧者の API トークンでプロジェクトを作れた: %d", w.Code)
	}
}

type userResp struct {
	ID                 int64  `json:"id"`
	Username           string `json:"username"`
	Role               string `json:"role"`
	Disabled           bool   `json:"disabled"`
	MustChangePassword bool   `json:"mustChangePassword"`
	TemporaryPassword  string `json:"temporaryPassword"`
}

// TestUserManagement は、管理者による利用者の追加、ロールの変更、停止、パスワードの再設定、削除を確かめる。
func TestUserManagement(t *testing.T) {
	s := newTestServer(t) // testUser（ID 1）は管理者
	h := s.Handler()
	seedFinding(t, s)
	admin := browser(withCookie(testToken))
	call := func(method, path, body string, opts []reqOpt) (int, userResp, string) {
		t.Helper()
		w := do(t, h, method, path, strings.NewReader(body), opts...)
		var u userResp
		_ = json.Unmarshal(w.Body.Bytes(), &u)
		return w.Code, u, w.Body.String()
	}
	loginCode := func(user, pw string) int {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
		return do(t, h, http.MethodPost, "/api/auth/login", strings.NewReader(string(b)), browser()...).Code
	}

	// 追加。
	for _, tt := range []struct {
		name, body string
		opts       []reqOpt
		want       int
		wantBody   string
	}{
		{"API トークンからは追加できない", `{"username":"mika@example.com","role":"member"}`, []reqOpt{withBearer(testToken), withJSON()}, http.StatusForbidden, "session_required"},
		{"不正なロール", `{"username":"mika@example.com","role":"owner"}`, admin, http.StatusBadRequest, "role は"},
		{"メールアドレスでない ID", `{"username":"mika","role":"member"}`, admin, http.StatusBadRequest, "メールアドレスの形"},
		{"使われているメールアドレス", `{"username":"` + testUser + `","role":"member"}`, admin, http.StatusConflict, "username_taken"},
		{"パスワードは指定できない", `{"username":"mika@example.com","role":"member","password":"x"}`, admin, http.StatusBadRequest, "JSON が不正"},
	} {
		if code, _, body := call(http.MethodPost, "/api/users", tt.body, tt.opts); code != tt.want || !strings.Contains(body, tt.wantBody) {
			t.Fatalf("%s: status = %d, body = %s", tt.name, code, body)
		}
	}
	code, mika, body := call(http.MethodPost, "/api/users", `{"username":" Mika@Example.com ","role":"member"}`, admin)
	if code != http.StatusCreated || mika.Username != "mika@example.com" || mika.Role != store.RoleMember || !mika.MustChangePassword || len(mika.TemporaryPassword) != 20 {
		t.Fatalf("create: status = %d, body = %s", code, body)
	}
	if strings.Contains(body, "argon2") {
		t.Fatalf("応答にパスワードのハッシュが入っている: %s", body)
	}
	path := "/api/users/" + itoa(mika.ID)

	// 一覧に、パスワードに関わる値は出ない。
	w := do(t, h, http.MethodGet, "/api/users", nil, withCookie(testToken))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"mika@example.com"`) || strings.Contains(w.Body.String(), "argon2") || strings.Contains(w.Body.String(), "temporaryPassword") {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}

	// 仮のパスワードでログインし、パスワードを変えると、メンバーとして使える。
	c := login(t, h, "mika@example.com", mika.TemporaryPassword)
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withCookie(c)); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "password_change_required") {
		t.Fatalf("仮のパスワードのまま使えた: %d %s", w.Code, w.Body)
	}
	b, _ := json.Marshal(map[string]string{"currentPassword": mika.TemporaryPassword, "newPassword": testPassword})
	if w := do(t, h, http.MethodPut, "/api/me/password", strings.NewReader(string(b)), browser(withCookie(c))...); w.Code != http.StatusNoContent {
		t.Fatalf("パスワードの変更: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPut, "/api/findings/1/track", strings.NewReader(`{"status":"in_progress"}`), browser(withCookie(c))...); w.Code != http.StatusOK {
		t.Fatalf("メンバーがステータスを変えられない: %d %s", w.Code, w.Body)
	}
	const mikaToken = "vln_00000000000000000000000000000000000000000000000000000000000000bb"
	if _, err := s.Store.CreateAPIToken(t.Context(), mika.ID, "cli", auth.HashToken(mikaToken), nil); err != nil {
		t.Fatal(err)
	}
	alive := func(cookie string) bool {
		return do(t, h, http.MethodGet, "/api/me", nil, withCookie(cookie)).Code == http.StatusOK
	}

	// ロールを変えると、セッションが失効し、ログインし直すと新しいロールで動く。
	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"不正なロール", `{"role":"owner","disabled":false}`, http.StatusBadRequest},
		{"disabled が無い", `{"role":"viewer"}`, http.StatusBadRequest},
	} {
		if code, _, body := call(http.MethodPut, path, tt.body, admin); code != tt.want {
			t.Fatalf("%s: status = %d, body = %s", tt.name, code, body)
		}
	}
	if !alive(c) {
		t.Fatal("失敗した変更でセッションが切れた")
	}
	if code, u, body := call(http.MethodPut, path, `{"role":"viewer","disabled":false}`, admin); code != http.StatusOK || u.Role != store.RoleViewer {
		t.Fatalf("ロールの変更: %d %s", code, body)
	}
	if alive(c) {
		t.Fatal("ロールを変えてもセッションが残っている")
	}
	c = login(t, h, "mika@example.com", testPassword)
	if w := do(t, h, http.MethodPut, "/api/findings/1/track", strings.NewReader(`{"status":"fixed"}`), browser(withCookie(c))...); w.Code != http.StatusForbidden {
		t.Fatalf("閲覧者にしたのにステータスを変えられる: %d", w.Code)
	}

	// 停止すると、セッションも API トークンも使えず、ログインもできない。応答は、パスワードが違うときと同じ。
	if code, u, body := call(http.MethodPut, path, `{"role":"viewer","disabled":true}`, admin); code != http.StatusOK || !u.Disabled {
		t.Fatalf("停止: %d %s", code, body)
	}
	if alive(c) || loginCode("mika@example.com", testPassword) != http.StatusUnauthorized {
		t.Fatal("停止した利用者が使える")
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withBearer(mikaToken)); w.Code != http.StatusUnauthorized {
		t.Fatalf("停止した利用者の API トークンが使える: %d", w.Code)
	}
	// 再開。
	if code, _, body := call(http.MethodPut, path, `{"role":"member","disabled":false}`, admin); code != http.StatusOK {
		t.Fatalf("再開: %d %s", code, body)
	}
	c = login(t, h, "mika@example.com", testPassword)

	// パスワードの再設定。古いパスワードとセッションは使えなくなり、仮のパスワードで入って変更を求められる。
	code, reset, body := call(http.MethodPost, path+"/password", "", admin)
	if code != http.StatusOK || len(reset.TemporaryPassword) != 20 || !reset.MustChangePassword || reset.TemporaryPassword == mika.TemporaryPassword {
		t.Fatalf("再設定: %d %s", code, body)
	}
	if alive(c) || loginCode("mika@example.com", testPassword) != http.StatusUnauthorized {
		t.Fatal("再設定のあとも、古いパスワードかセッションが使える")
	}
	c = login(t, h, "mika@example.com", reset.TemporaryPassword)
	if w := do(t, h, http.MethodGet, "/api/me", nil, withCookie(c)); !strings.Contains(w.Body.String(), `"mustChangePassword":true`) {
		t.Fatalf("再設定のあとに変更を求められない: %s", w.Body)
	}
	// API トークンは再設定でも消さない（2026-12-06 の利用者の決定。#356）。本人が新しいパスワードを決めるまでは止まり、決めると使える。
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withBearer(mikaToken)); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "password_change_required") {
		t.Fatalf("再設定のあと、変更の前に API トークンが使える: %d %s", w.Code, w.Body)
	}
	b, _ = json.Marshal(map[string]string{"currentPassword": reset.TemporaryPassword, "newPassword": testPassword2})
	if w := do(t, h, http.MethodPut, "/api/me/password", strings.NewReader(string(b)), browser(withCookie(c))...); w.Code != http.StatusNoContent {
		t.Fatalf("再設定のあとのパスワードの変更: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withBearer(mikaToken)); w.Code != http.StatusOK {
		t.Fatalf("パスワードを決めたあとも API トークンが使えない: %d %s", w.Code, w.Body)
	}

	// ほかの組織の利用者には届かない。
	org2, err := s.Store.CreateOrganization(t.Context(), "other")
	if err != nil {
		t.Fatal(err)
	}
	outsider := addTestUser(t, s, org2.ID, "outsider", store.RoleAdmin, "5555555555555555555555555555555555555555555555555555555555555555")
	other := "/api/users/" + itoa(outsider.ID)
	for _, tt := range []struct{ method, path, body string }{
		{http.MethodPut, other, `{"role":"viewer","disabled":true}`},
		{http.MethodPost, other + "/password", ""},
		{http.MethodDelete, other, ""},
	} {
		if code, _, body := call(tt.method, tt.path, tt.body, admin); code != http.StatusNotFound {
			t.Fatalf("%s %s: ほかの組織の利用者に届いた: %d %s", tt.method, tt.path, code, body)
		}
	}
	if w := do(t, h, http.MethodGet, "/api/users", nil, withCookie(testToken)); strings.Contains(w.Body.String(), "outsider") {
		t.Fatalf("一覧に、ほかの組織の利用者が出た: %s", w.Body)
	}

	// 削除。アカウントは消えるが、その利用者の操作の履歴は「削除済みの利用者」として残る（名前は残さない）。
	if code, _, body := call(http.MethodDelete, path, "", admin); code != http.StatusNoContent {
		t.Fatalf("削除: %d %s", code, body)
	}
	if alive(c) || loginCode("mika@example.com", testPassword2) != http.StatusUnauthorized {
		t.Fatal("消した利用者が使える")
	}
	if w := do(t, h, http.MethodGet, "/api/projects", nil, withBearer(mikaToken)); w.Code != http.StatusUnauthorized {
		t.Fatalf("消した利用者の API トークンが使える: %d", w.Code)
	}
	if code, _, _ := call(http.MethodDelete, path, "", admin); code != http.StatusNotFound {
		t.Fatalf("2回目の削除: %d", code)
	}
	w = do(t, h, http.MethodGet, "/api/findings/1/track", nil, withCookie(testToken))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"userId":`+itoa(mika.ID)+`,"username":""`) || strings.Contains(w.Body.String(), "mika@example.com") {
		t.Fatalf("消した利用者の履歴: %s", w.Body)
	}
	// 同じメールアドレスで作り直しても、別の番号になる（前の利用者の履歴と混ざらない）。
	if code, again, body := call(http.MethodPost, "/api/users", `{"username":"mika@example.com","role":"viewer"}`, admin); code != http.StatusCreated || again.ID <= mika.ID {
		t.Fatalf("作り直し: %d %s", code, body)
	}
}

// TestLastAdmin は、ログインできる管理者が1人もいなくなる操作を断ることを確かめる。
func TestLastAdmin(t *testing.T) {
	s := newTestServer(t) // testUser（ID 1）は、ただ1人の管理者
	h := s.Handler()
	admin := browser(withCookie(testToken))
	call := func(method, path, body string) (int, string) {
		t.Helper()
		w := do(t, h, method, path, strings.NewReader(body), admin...)
		return w.Code, w.Body.String()
	}
	for _, tt := range []struct {
		name, method, path, body string
		wantBody                 string
	}{
		{"自分のロールを下げる", http.MethodPut, "/api/users/1", `{"role":"member","disabled":false}`, "last_admin"},
		{"自分を停止する", http.MethodPut, "/api/users/1", `{"role":"admin","disabled":true}`, "self_change"},
		{"自分を削除する", http.MethodDelete, "/api/users/1", "", "self_change"},
	} {
		if code, body := call(tt.method, tt.path, tt.body); code != http.StatusConflict || !strings.Contains(body, tt.wantBody) {
			t.Fatalf("%s: status = %d, body = %s", tt.name, code, body)
		}
	}
	// 停止している管理者は、数に入れない。
	const secondToken = "6666666666666666666666666666666666666666666666666666666666666666"
	second := addTestUser(t, s, store.DefaultOrganizationID, "second", store.RoleAdmin, secondToken)
	if _, _, err := s.Store.UpdateUser(t.Context(), store.DefaultOrganizationID, second.ID, store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	if code, body := call(http.MethodPut, "/api/users/1", `{"role":"member","disabled":false}`); code != http.StatusConflict || !strings.Contains(body, "last_admin") {
		t.Fatalf("停止中の管理者しか残らないのに、ロールを下げられた: %d %s", code, body)
	}
	// ほかにログインできる管理者がいれば、ロールを下げられる。
	if _, _, err := s.Store.UpdateUser(t.Context(), store.DefaultOrganizationID, second.ID, store.RoleAdmin, false); err != nil {
		t.Fatal(err)
	}
	if code, body := call(http.MethodPut, "/api/users/1", `{"role":"member","disabled":false}`); code != http.StatusOK {
		t.Fatalf("管理者が2人いるのに、ロールを下げられない: %d %s", code, body)
	}
	// 残った1人は、消せない。
	if err := s.Store.DeleteUser(t.Context(), store.DefaultOrganizationID, second.ID); err == nil {
		t.Fatal("最後の管理者を消せた")
	}
}
