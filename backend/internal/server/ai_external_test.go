package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// fakeExternal はテスト用の外部 AI。通信はしない。
type fakeExternal struct{ calls int }

func (p *fakeExternal) Name() string { return "openai" }
func (p *fakeExternal) Complete(context.Context, ai.Request) (ai.Response, error) {
	p.calls++
	return ai.Response{}, errors.New("not used")
}
func (p *fakeExternal) Models(context.Context) ([]string, error) { return nil, nil }

// useExternal は、外部 AI を OpenAI の test-model にし、API キーを保存した状態で、プロバイダを p にする。
func useExternal(t *testing.T, s *Server, p ai.Provider) {
	t.Helper()
	if err := s.Analyzer.SetExternalConfig(t.Context(), ai.ProviderOpenAI, "test-model"); err != nil {
		t.Fatal(err)
	}
	creds := &fakeCreds{m: map[string]string{ai.APIKeyRef(ai.ProviderOpenAI): "sk-test-7f3a9c1e5b2d8046aa"}}
	s.Credentials, s.Analyzer.Secrets = creds, creds
	s.Analyzer.NewExternal = func(string, string) ai.Provider { return p }
}

func TestExternalAIAPI(t *testing.T) {
	s := newTestServer(t) // testToken は管理者
	h := s.Handler()
	seedFinding(t, s)
	addTestUser(t, s, store.DefaultOrganizationID, "member", store.RoleMember, memberToken)
	ext := &fakeExternal{}
	useExternal(t, s, ext)
	admin := browser(withCookie(testToken), withJSON())
	member := browser(withCookie(memberToken), withJSON())

	// 既定は無効。プレビューも作れない。
	w := do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":false`) || !strings.Contains(w.Body.String(), `"configured":true`) {
		t.Fatalf("設定: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/findings/1/external-previews", nil, member...); w.Code != http.StatusConflict {
		t.Fatalf("無効: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(`{}`), admin...); w.Code != http.StatusBadRequest {
		t.Fatalf("enabled なし: %d", w.Code)
	}
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(`{"enabled":true}`), admin...); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("有効にする: %d %s", w.Code, w.Body)
	}

	// 機密区分と送信レベル。区分の上限を超えるものは拒否する。
	for _, tt := range []struct {
		body string
		want int
	}{
		{`{"classification":"C3","sendLevel":"metadata"}`, http.StatusBadRequest},
		{`{"classification":"C2","sendLevel":"full"}`, http.StatusBadRequest},
		{`{"classification":"C9","sendLevel":"none"}`, http.StatusBadRequest},
		{`{"classification":"C1","sendLevel":"snippet","extra":1}`, http.StatusBadRequest},
		{`{"classification":"C1","sendLevel":"snippet"}`, http.StatusOK},
	} {
		if w := do(t, h, http.MethodPut, "/api/projects/1/ai-policy", strings.NewReader(tt.body), admin...); w.Code != tt.want {
			t.Fatalf("%s: %d, want %d (%s)", tt.body, w.Code, tt.want, w.Body)
		}
	}
	w = do(t, h, http.MethodGet, "/api/projects/1", nil, admin...)
	if !strings.Contains(w.Body.String(), `"classification":"C1"`) || !strings.Contains(w.Body.String(), `"sendLevel":"snippet"`) {
		t.Fatalf("プロジェクト: %s", w.Body)
	}

	// メンバーがプレビューを作る。
	w = do(t, h, http.MethodPost, "/api/findings/1/external-previews", nil, member...)
	if w.Code != http.StatusCreated {
		t.Fatalf("プレビュー: %d %s", w.Code, w.Body)
	}
	var pv ai.Preview
	if err := json.Unmarshal(w.Body.Bytes(), &pv); err != nil || pv.Transmission.ID == 0 || pv.User == "" {
		t.Fatalf("プレビュー: %+v, %v", pv, err)
	}
	confirm := "/api/findings/1/external-previews/" + strconv.FormatInt(pv.Transmission.ID, 10) + "/confirm"

	// API トークンでは確認できない（画面で内容を見た本人だけが送れる）。
	if w := do(t, h, http.MethodPost, confirm, nil, withBearer(memberToken), withJSON()); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "session_required") {
		t.Fatalf("トークン: %d %s", w.Code, w.Body)
	}
	// ほかの利用者（管理者でも）は確認できない。
	if w := do(t, h, http.MethodPost, confirm, nil, admin...); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not_preview_owner") {
		t.Fatalf("ほかの利用者: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, confirm, nil, member...); w.Code != http.StatusAccepted {
		t.Fatalf("確認: %d %s", w.Code, w.Body)
	}
	if ext.calls != 0 {
		t.Fatal("API の中で送った（送るのはワーカー）")
	}

	// 送信ログは閲覧者以上が見られる。内容（コード）は返さない。
	w = do(t, h, http.MethodGet, "/api/projects/1/ai-transmissions", nil, admin...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"confirmed"`) || strings.Contains(w.Body.String(), pv.User[:20]) {
		t.Fatalf("送信ログ: %d %s", w.Code, w.Body)
	}

	// 監査ログに、区分の変更、有効化、プレビュー、確認が残る。
	db := rawDB(t, s)
	for _, action := range []string{"settings.ai_external.update", "project.ai_policy.update", "ai.external.preview", "ai.external.confirm"} {
		var n int
		if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_logs WHERE action = ?`, action).Scan(&n); err != nil || n != 1 {
			t.Errorf("監査ログ %s: %d, %v", action, n, err)
		}
	}

	// プロジェクトを消すと、送信ログと送る内容のファイルも消える。
	path := s.WS.TransmissionPath(1, pv.Transmission.ID)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("送る内容のファイルが無い: %v", err)
	}
	if w := do(t, h, http.MethodDelete, "/api/projects/1", nil, admin...); w.Code != http.StatusNoContent {
		t.Fatalf("削除: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ファイルが残っている: %v", err)
	}
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM ai_transmissions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("送信ログが残っている: %d, %v", n, err)
	}
}

func TestExternalAILimitsAPI(t *testing.T) {
	s := newTestServer(t) // testToken は管理者
	h := s.Handler()
	admin := browser(withCookie(testToken), withJSON())

	// 既定値（1回 4,000 トークン、1日 20 回）と、きょうの使用量を返す。
	w := do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"maxTokensPerRequest":4000`) || !strings.Contains(w.Body.String(), `"maxRequestsPerDay":20`) ||
		!strings.Contains(w.Body.String(), `"today":{"requests":0`) {
		t.Fatalf("既定値: %d %s", w.Code, w.Body)
	}
	for _, tt := range []struct {
		body string
		want int
	}{
		{`{"maxTokensPerRequest":1999}`, http.StatusBadRequest},
		{`{"maxRequestsPerDay":0}`, http.StatusBadRequest},
		{`{"maxRequestsPerDay":1001}`, http.StatusBadRequest},
		{`{"maxRequestsPerDay":"5"}`, http.StatusBadRequest},
		{`{"maxRequestsPerDay":5}`, http.StatusOK}, // 指定した項目だけを変える
	} {
		if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(tt.body), admin...); w.Code != tt.want {
			t.Fatalf("%s: %d, want %d (%s)", tt.body, w.Code, tt.want, w.Body)
		}
	}
	w = do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...)
	if !strings.Contains(w.Body.String(), `"maxTokensPerRequest":4000`) || !strings.Contains(w.Body.String(), `"maxRequestsPerDay":5`) || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("変更後: %s", w.Body)
	}
	// 同じ値をもう一度送っても、監査ログは増えない。
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(`{"maxRequestsPerDay":5}`), admin...); w.Code != http.StatusOK {
		t.Fatalf("同じ値: %d", w.Code)
	}
	var n int
	if err := rawDB(t, s).QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.ai_external.update' AND detail LIKE '%maxRequestsPerDay=5%'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("監査ログ: %d, %v", n, err)
	}
}

func TestExternalAILimitError(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	seedFinding(t, s)
	useExternal(t, s, &fakeExternal{})
	admin := browser(withCookie(testToken), withJSON())
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(`{"enabled":true,"maxRequestsPerDay":1}`), admin...); w.Code != http.StatusOK {
		t.Fatalf("設定: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPut, "/api/projects/1/ai-policy", strings.NewReader(`{"classification":"C1","sendLevel":"snippet"}`), admin...); w.Code != http.StatusOK {
		t.Fatalf("区分: %d %s", w.Code, w.Body)
	}
	// 1回目は確認まで進める（送信待ちも回数に数える）。
	w := do(t, h, http.MethodPost, "/api/findings/1/external-previews", nil, admin...)
	var pv ai.Preview
	if err := json.Unmarshal(w.Body.Bytes(), &pv); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("プレビュー: %d %s", w.Code, w.Body)
	}
	confirm := "/api/findings/1/external-previews/" + strconv.FormatInt(pv.Transmission.ID, 10) + "/confirm"
	if w := do(t, h, http.MethodPost, confirm, nil, admin...); w.Code != http.StatusAccepted {
		t.Fatalf("確認: %d %s", w.Code, w.Body)
	}
	// 2回目は、上限に達したことを利用者に見せる。
	w = do(t, h, http.MethodPost, "/api/findings/1/external-previews", nil, admin...)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "external_ai_unavailable") || !strings.Contains(w.Body.String(), "呼び出し回数が上限") {
		t.Fatalf("上限: %d %s", w.Code, w.Body)
	}
}

func TestExternalAIProviderSettingsAPI(t *testing.T) {
	s := newTestServer(t) // testToken は管理者
	h := s.Handler()
	creds := &fakeCreds{m: map[string]string{}}
	s.Credentials, s.Analyzer.Secrets = creds, creds
	admin := browser(withCookie(testToken), withJSON())
	const key = "sk-test-9d41c07be2a35f86c1"

	// 保存先の種類を返す（Issue #445）。設定していなければ none。
	if w := do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...); !strings.Contains(w.Body.String(), `"apiKeyStore":"none"`) {
		t.Fatalf("保存先の既定: %s", w.Body)
	}
	s.Analyzer.SecretsKind = "sealed"
	if w := do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...); !strings.Contains(w.Body.String(), `"apiKeyStore":"sealed"`) {
		t.Fatalf("保存先: %s", w.Body)
	}

	// プロバイダとモデル。
	for _, tt := range []struct {
		body string
		want int
	}{
		{`{"provider":"local","model":"m"}`, http.StatusBadRequest},
		{`{"provider":"openai","model":"a b"}`, http.StatusBadRequest},
		{`{"provider":"anthropic","model":"claude-opus-5-5"}`, http.StatusOK},
	} {
		if w := do(t, h, http.MethodPut, "/api/settings/ai/external", strings.NewReader(tt.body), admin...); w.Code != tt.want {
			t.Fatalf("%s: %d, want %d (%s)", tt.body, w.Code, tt.want, w.Body)
		}
	}
	w := do(t, h, http.MethodGet, "/api/settings/ai/external", nil, admin...)
	if !strings.Contains(w.Body.String(), `"configured":true`) || !strings.Contains(w.Body.String(), `"provider":"anthropic"`) ||
		!strings.Contains(w.Body.String(), `"apiKeySaved":false`) {
		t.Fatalf("設定: %s", w.Body)
	}

	// API キーの保存。値は返さず、監査ログにも残さない。API トークンでは保存できない。
	body := `{"provider":"anthropic","apiKey":"` + key + `"}`
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external/api-key", strings.NewReader(body), withBearer(testToken), withJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("トークン: %d", w.Code)
	}
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external/api-key", strings.NewReader(`{"provider":"anthropic","apiKey":"short"}`), admin...); w.Code != http.StatusBadRequest {
		t.Fatalf("短いキー: %d", w.Code)
	}
	w = do(t, h, http.MethodPut, "/api/settings/ai/external/api-key", strings.NewReader(body), admin...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"apiKeySaved":true`) || strings.Contains(w.Body.String(), key) {
		t.Fatalf("保存: %d %s", w.Code, w.Body)
	}
	if creds.m[ai.APIKeyRef(ai.ProviderAnthropic)] != key {
		t.Fatal("資格情報ストアに無い")
	}
	db := rawDB(t, s)
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT (SELECT COUNT(*) FROM audit_logs WHERE detail LIKE '%sk-test%') + (SELECT COUNT(*) FROM settings WHERE value LIKE '%sk-test%')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("DB にキーがある: %d, %v", n, err)
	}
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_logs WHERE action = 'credential.save' AND detail = 'kind=ai_api_key provider=anthropic'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("監査ログ: %d, %v", n, err)
	}

	// 資格情報ストアが使えなければ 503（送るときに入力してもらう）。
	creds.fail = true
	if w := do(t, h, http.MethodPut, "/api/settings/ai/external/api-key", strings.NewReader(body), admin...); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), key) {
		t.Fatalf("使えない: %d %s", w.Code, w.Body)
	}
	creds.fail = false

	// 削除。
	if w := do(t, h, http.MethodDelete, "/api/settings/ai/external/api-key/anthropic", nil, admin...); w.Code != http.StatusNoContent {
		t.Fatalf("削除: %d %s", w.Code, w.Body)
	}
	if _, ok := creds.m[ai.APIKeyRef(ai.ProviderAnthropic)]; ok {
		t.Fatal("消えていない")
	}
	if w := do(t, h, http.MethodDelete, "/api/settings/ai/external/api-key/local", nil, admin...); w.Code != http.StatusBadRequest {
		t.Fatalf("知らないプロバイダ: %d", w.Code)
	}
}

func TestExternalAIConfirmWithEnteredKey(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	seedFinding(t, s)
	ext := &fakeExternal{}
	useExternal(t, s, ext)
	var used []string
	s.Analyzer.NewExternal = func(_, key string) ai.Provider {
		used = append(used, key)
		return ext
	}
	creds := &fakeCreds{m: map[string]string{}} // 保存したキーは無い
	s.Credentials, s.Analyzer.Secrets = creds, creds
	admin := browser(withCookie(testToken), withJSON())
	for _, req := range []struct{ path, body string }{
		{"/api/settings/ai/external", `{"enabled":true}`},
		{"/api/projects/1/ai-policy", `{"classification":"C1","sendLevel":"snippet"}`},
	} {
		if w := do(t, h, http.MethodPut, req.path, strings.NewReader(req.body), admin...); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", req.path, w.Code, w.Body)
		}
	}
	w := do(t, h, http.MethodPost, "/api/findings/1/external-previews", nil, admin...)
	var pv ai.Preview
	if err := json.Unmarshal(w.Body.Bytes(), &pv); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("プレビュー: %d %s", w.Code, w.Body)
	}
	confirm := "/api/findings/1/external-previews/" + strconv.FormatInt(pv.Transmission.ID, 10) + "/confirm"
	if w := do(t, h, http.MethodPost, confirm, nil, admin...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "api_key_required") {
		t.Fatalf("キーなし: %d %s", w.Code, w.Body)
	}
	const key = "sk-test-41f0a9d7c3e2b85d60"
	w = do(t, h, http.MethodPost, confirm, strings.NewReader(`{"apiKey":"`+key+`"}`), admin...)
	if w.Code != http.StatusAccepted || strings.Contains(w.Body.String(), key) {
		t.Fatalf("確認: %d %s", w.Code, w.Body)
	}
	// 送るのはワーカー（入力したキーで送ることは ai パッケージのテストで確かめる）。ここでは保存しないことを確かめる。
	if len(used) != 0 {
		t.Fatal("API の中で送った")
	}
	if len(creds.m) != 0 {
		t.Fatal("入力したキーを保存した")
	}
}
