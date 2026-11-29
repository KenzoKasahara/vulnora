package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #248: スキャンの条件の取得と保存。入力の検証、ロール、監査ログ（パターンの文字列を残さない）。
func TestScanScopeAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	addTestUser(t, s, store.DefaultOrganizationID, "viewer", store.RoleViewer, viewerToken)
	addTestUser(t, s, store.DefaultOrganizationID, "member", store.RoleMember, memberToken)
	p, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/projects/" + strconv.FormatInt(p.ID, 10) + "/scan-scope"
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig), withJSON()}

	get := func(t *testing.T) scanscope.Scope {
		t.Helper()
		w := do(t, h, http.MethodGet, path, nil, withBearer(viewerToken))
		if w.Code != http.StatusOK {
			t.Fatalf("GET: status = %d, body = %s", w.Code, w.Body)
		}
		var sc scanscope.Scope
		if err := json.Unmarshal(w.Body.Bytes(), &sc); err != nil {
			t.Fatal(err)
		}
		return sc
	}

	// 条件を置いていなければ既定（全部）を返す。閲覧者も読める。
	if sc := get(t); !sc.IsDefault() || sc.Include == nil || sc.Exclude == nil {
		t.Fatalf("既定 = %+v", sc)
	}

	tests := []struct {
		name string
		body string
		want int
	}{
		{"保存", `{"include":["src/","infra/"],"exclude":["**/testdata/"],"tools":["secrets","sast"]}`, http.StatusOK},
		{"tools がない", `{"include":["src/"]}`, http.StatusBadRequest},
		{"tools が null", `{"tools":null}`, http.StatusBadRequest},
		{"tools が空", `{"tools":[]}`, http.StatusBadRequest},
		{"知らないツール", `{"tools":["dast","secrets"]}`, http.StatusBadRequest},
		{"Secrets を外す", `{"tools":["sast","sca","iac"]}`, http.StatusBadRequest},
		{"絶対パス", `{"include":["/etc/"],"tools":["sast"]}`, http.StatusBadRequest},
		{"親ディレクトリ", `{"include":["../x"],"tools":["sast"]}`, http.StatusBadRequest},
		{"否定", `{"exclude":["!src/"],"tools":["sast"]}`, http.StatusBadRequest},
		{"null の要素", `{"exclude":[null],"tools":["sast"]}`, http.StatusBadRequest},
		{"型が違う", `{"include":"src/","tools":["sast"]}`, http.StatusBadRequest},
		{"知らない項目", `{"tools":["sast"],"paths":["src/"]}`, http.StatusBadRequest},
		{"長すぎる", `{"include":["` + strings.Repeat("a", scanscope.MaxPatternBytes+1) + `"],"tools":["sast"]}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(t, h, http.MethodPut, path, strings.NewReader(tt.body), auth...)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tt.want, w.Body)
			}
		})
	}

	// 不正な入力では、保存した内容が変わらない。ツールは決まった順に並べ直す。
	sc := get(t)
	if !slices.Equal(sc.Include, []string{"src/", "infra/"}) || !slices.Equal(sc.Exclude, []string{"**/testdata/"}) || !slices.Equal(sc.Tools, []string{"sast", "secrets"}) {
		t.Fatalf("保存した条件 = %+v", sc)
	}

	// 監査ログは変わったときだけ、件数とツールだけを残す。
	where := `action = 'project.scan_scope.update'`
	if n := auditCount(t, s, where); n != 1 {
		t.Fatalf("監査ログ = %d 件", n)
	}
	if n := auditCount(t, s, where+` AND detail = 'include=2,exclude=1,tools=sast,secrets'`); n != 1 {
		t.Fatal("監査ログの中身が件数とツールだけになっていない")
	}
	if n := auditCount(t, s, `detail LIKE '%testdata%' OR detail LIKE '%src/%'`); n != 0 {
		t.Fatal("監査ログにパターンの文字列が入っている")
	}
	body := `{"include":["src/","infra/"],"exclude":["**/testdata/"],"tools":["sast","secrets"]}`
	if w := do(t, h, http.MethodPut, path, strings.NewReader(body), auth...); w.Code != http.StatusOK {
		t.Fatalf("同じ内容: status = %d", w.Code)
	}
	if n := auditCount(t, s, where); n != 1 {
		t.Fatalf("変わっていないのに監査ログが増えた: %d 件", n)
	}

	// メンバーは保存でき、閲覧者は保存できない。全部に戻すと、保存の形は空（条件なし）になる。
	all := `{"tools":["sast","sca","iac","secrets"]}`
	if w := do(t, h, http.MethodPut, path, strings.NewReader(all), withBearer(viewerToken), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("閲覧者: status = %d", w.Code)
	}
	if w := do(t, h, http.MethodPut, path, strings.NewReader(all), withBearer(memberToken), withJSON()); w.Code != http.StatusOK {
		t.Fatalf("メンバー: status = %d, body = %s", w.Code, w.Body)
	}
	if raw, err := s.Store.ScanScope(ctx, p.ID); err != nil || raw != "" {
		t.Fatalf("全部に戻したあとの保存の形 = %q, %v", raw, err)
	}

	// 存在しないプロジェクト
	if w := do(t, h, http.MethodGet, "/api/projects/999/scan-scope", nil, withBearer(viewerToken)); w.Code != http.StatusNotFound {
		t.Fatalf("存在しないプロジェクト: status = %d", w.Code)
	}
}

// Issue #248: 保存してある条件が読めない（版を上げて検証の規則が変わったなど）ときは、スキャンを受け付けず、
// 内部エラーではなく 400 と直し方を返す。保存し直せばスキャンできる。
func TestCreateScanWithInvalidStoredScope(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	p, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WS.EnsureProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.WS.UploadSourceDir(p.ID, 1), 0o700); err != nil {
		t.Fatal(err)
	}
	// いまの規則では通らない条件を、DB に直接置く。
	if _, err := s.Store.SetScanScope(ctx, p.ID, `{"include":["/abs"],"exclude":[],"tools":["sast"]}`); err != nil {
		t.Fatal(err)
	}
	pid := strconv.FormatInt(p.ID, 10)
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	w := do(t, h, http.MethodPost, "/api/projects/"+pid+"/scans", nil, auth...)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_scope") || !strings.Contains(w.Body.String(), "保存し直して") {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "/abs") {
		t.Fatal("応答に保存してある条件の中身が出ている")
	}
	body := `{"include":["src/"],"tools":["sast","secrets"]}`
	if w := do(t, h, http.MethodPut, "/api/projects/"+pid+"/scan-scope", strings.NewReader(body), append(auth, withJSON())...); w.Code != http.StatusOK {
		t.Fatalf("保存し直し: status = %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/"+pid+"/scans", nil, auth...); w.Code != http.StatusAccepted {
		t.Fatalf("保存し直したあと: status = %d, body = %s", w.Code, w.Body)
	}
}
