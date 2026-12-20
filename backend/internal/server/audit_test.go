package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// TestListAuditLogs は、監査ログの API が、ログインしている管理者の組織のものだけを返し、入力を検証することを確かめる（Issue #332）。
// メンバーと閲覧者が呼べないことは TestRolesOnEveryRoute で確かめる。
func TestListAuditLogs(t *testing.T) {
	s := newTestServer(t) // testToken は既定の組織の管理者
	h := s.Handler()
	ctx := t.Context()
	org2, err := s.Store.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	const outsider = "2222222222222222222222222222222222222222222222222222222222222222"
	addTestUser(t, s, org2.ID, "outsider@example.com", store.RoleAdmin, outsider)

	// 既定の組織のプロジェクトを作る（監査ログ project.create が残る）。ほかの組織の管理者もプロジェクトを作る。
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"mine"}`), browser(withCookie(testToken), withJSON())...); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"theirs"}`), browser(withCookie(outsider), withJSON())...); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}

	list := func(token, query string, opts ...reqOpt) (listResponse[store.AuditLog], int) {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/audit-logs"+query, nil, append(browser(withCookie(token)), opts...)...)
		var body listResponse[store.AuditLog]
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
		}
		return body, w.Code
	}

	t.Run("自分の組織のものだけを返す", func(t *testing.T) {
		for _, tt := range []struct{ token, user string }{{testToken, testUser}, {outsider, "outsider@example.com"}} {
			body, code := list(tt.token, "?action=project.")
			if code != http.StatusOK || body.Total != 1 || len(body.Items) != 1 {
				t.Fatalf("%s: status %d, %+v", tt.user, code, body)
			}
			if a := body.Items[0]; a.Action != "project.create" || a.Username == nil || *a.Username != tt.user {
				t.Fatalf("%s: %+v", tt.user, a)
			}
		}
	})

	t.Run("API トークンでは読めない（画面のセッションだけ）", func(t *testing.T) {
		w := do(t, h, http.MethodGet, "/api/audit-logs", nil, withBearer(testToken))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"session_required"`) || strings.Contains(w.Body.String(), "project.create") {
			t.Fatalf("status %d %s", w.Code, w.Body)
		}
	})

	t.Run("見たことは監査ログに残さない", func(t *testing.T) {
		before, _ := list(testToken, "")
		after, _ := list(testToken, "")
		if before.Total != after.Total {
			t.Fatalf("見るたびに増えた: %d → %d", before.Total, after.Total)
		}
	})

	for _, tt := range []struct{ name, query string }{
		{"from が時刻でない", "?from=" + url.QueryEscape("2026-12-01")},
		{"to が時刻でない", "?to=yesterday"},
		{"from が to より後", "?from=" + url.QueryEscape("2026-12-02T00:00:00Z") + "&to=" + url.QueryEscape("2026-12-01T00:00:00Z")},
		{"action に使えない文字", "?action=" + url.QueryEscape("auth.%")},
		{"action が大文字", "?action=AUTH."},
		{"action が長すぎる", "?action=" + strings.Repeat("a", 65)},
		{"userId が数字でない", "?userId=abc"},
		{"userId が 0", "?userId=0"},
		{"limit が上限を超える", "?limit=501"},
	} {
		t.Run("拒否: "+tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodGet, "/api/audit-logs"+tt.query, nil, browser(withCookie(testToken))...)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"invalid_input"`) {
				t.Fatalf("status %d %s", w.Code, w.Body)
			}
		})
	}

	t.Run("期間と利用者で絞る", func(t *testing.T) {
		me, err := s.Store.ListUsers(ctx, store.DefaultOrganizationID)
		if err != nil || len(me) != 1 {
			t.Fatal(me, err)
		}
		q := "?userId=" + itoa(me[0].ID) + "&from=" + url.QueryEscape("2000-01-01T00:00:00Z") + "&to=" + url.QueryEscape("2999-01-01T00:00:00+09:00")
		body, code := list(testToken, q)
		if code != http.StatusOK || body.Total == 0 {
			t.Fatalf("status %d, %+v", code, body)
		}
		for _, a := range body.Items {
			if a.UserID == nil || *a.UserID != me[0].ID {
				t.Fatalf("ほかの利用者の行: %+v", a)
			}
		}
		body, _ = list(testToken, "?from="+url.QueryEscape("2999-01-01T00:00:00Z"))
		if body.Total != 0 {
			t.Fatalf("未来からの期間で行がある: %+v", body)
		}
	})
}
