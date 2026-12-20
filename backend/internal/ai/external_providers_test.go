package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// 外部 AI のプロバイダのテスト（Issue #101）。外には通信せず、httptest で応答を返す。

const providerTestKey = "sk-test-2b8e61c4d09f7a35e1"

type captured struct {
	path   string
	header http.Header
	body   map[string]any
}

func fakeAPI(t *testing.T, status int, resp string) (*httptest.Server, *captured) {
	t.Helper()
	c := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.path, c.header = r.URL.Path, r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &c.body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

var providerReq = Request{Model: "m", System: "sys", User: "data", MaxTokens: 1500, Schema: outputSchema, SchemaName: outputSchemaName}

func TestOpenAIProvider(t *testing.T) {
	ctx := context.Background()
	t.Run("要求の形", func(t *testing.T) {
		srv, c := fakeAPI(t, 200, `{"choices":[{"message":{"content":"{\"ok\":1}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7}}`)
		p := &OpenAI{APIKey: providerTestKey, BaseURL: srv.URL + "/v1", Client: NewExternalClient()}
		res, err := p.Complete(ctx, providerReq)
		if err != nil || res.Text != `{"ok":1}` || res.InputTokens != 11 || res.OutputTokens != 7 {
			t.Fatalf("res = %+v, err = %v", res, err)
		}
		if c.path != "/v1/chat/completions" || c.header.Get("Authorization") != "Bearer "+providerTestKey {
			t.Fatalf("path = %s, auth = %q", c.path, c.header.Get("Authorization"))
		}
		if _, ok := c.body["temperature"]; ok {
			t.Error("temperature を送った")
		}
		if _, ok := c.body["max_tokens"]; ok || c.body["max_completion_tokens"] != float64(1500) {
			t.Errorf("出力の上限: %v", c.body)
		}
		msgs := c.body["messages"].([]any)
		if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || msgs[1].(map[string]any)["content"] != "data" {
			t.Errorf("messages = %v", msgs)
		}
		rf, _ := json.Marshal(c.body["response_format"])
		if !strings.Contains(string(rf), `"strict":true`) || strings.Contains(string(rf), "maxItems") {
			t.Errorf("response_format = %s", rf)
		}
	})
	for _, tt := range []struct {
		name, resp string
		want       string
	}{
		{"途中で切れた", `{"choices":[{"message":{"content":"{"},"finish_reason":"length"}]}`, "途中で切れました"},
		{"回答を断った", `{"choices":[{"message":{"content":"","refusal":"no"},"finish_reason":"stop"}]}`, "断りました"},
		{"空", `{"choices":[]}`, "空です"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, 200, tt.resp)
			p := &OpenAI{APIKey: providerTestKey, BaseURL: srv.URL, Client: NewExternalClient()}
			var pe *ProviderError
			if _, err := p.Complete(ctx, providerReq); !errors.As(err, &pe) || !strings.Contains(pe.Msg, tt.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestAnthropicProvider(t *testing.T) {
	ctx := context.Background()
	t.Run("要求の形", func(t *testing.T) {
		srv, c := fakeAPI(t, 200, `{"content":[{"type":"thinking","thinking":""},{"type":"text","text":"{\"ok\":1}"}],"stop_reason":"end_turn","usage":{"input_tokens":13,"output_tokens":5}}`)
		p := &Anthropic{APIKey: providerTestKey, BaseURL: srv.URL + "/v1", Client: NewExternalClient()}
		res, err := p.Complete(ctx, providerReq)
		if err != nil || res.Text != `{"ok":1}` || res.InputTokens != 13 || res.OutputTokens != 5 {
			t.Fatalf("res = %+v, err = %v", res, err)
		}
		if c.path != "/v1/messages" || c.header.Get("x-api-key") != providerTestKey || c.header.Get("anthropic-version") != anthropicVersion ||
			c.header.Get("Authorization") != "" {
			t.Fatalf("path = %s, header = %v", c.path, c.header)
		}
		if c.body["system"] != "sys" || c.body["max_tokens"] != float64(1500) {
			t.Errorf("body = %v", c.body)
		}
		if _, ok := c.body["temperature"]; ok {
			t.Error("temperature を送った")
		}
		msgs := c.body["messages"].([]any)
		if len(msgs) != 1 || msgs[0].(map[string]any)["role"] != "user" || msgs[0].(map[string]any)["content"] != "data" {
			t.Errorf("messages = %v", msgs)
		}
		oc, _ := json.Marshal(c.body["output_config"])
		if !strings.Contains(string(oc), `"type":"json_schema"`) || !strings.Contains(string(oc), `"effort":"low"`) || strings.Contains(string(oc), "maxItems") {
			t.Errorf("output_config = %s", oc)
		}
	})
	for _, tt := range []struct {
		name, resp string
		want       string
	}{
		{"途中で切れた", `{"content":[{"type":"text","text":"{"}],"stop_reason":"max_tokens"}`, "途中で切れました"},
		{"回答を断った", `{"content":[],"stop_reason":"refusal"}`, "断りました"},
		{"空", `{"content":[],"stop_reason":"end_turn"}`, "空です"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, 200, tt.resp)
			p := &Anthropic{APIKey: providerTestKey, BaseURL: srv.URL, Client: NewExternalClient()}
			var pe *ProviderError
			if _, err := p.Complete(ctx, providerReq); !errors.As(err, &pe) || !strings.Contains(pe.Msg, tt.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// エラーの応答の本文（API キーや送った内容を含みうる）は、利用者に見せるエラーに入れない。
func TestExternalProviderErrors(t *testing.T) {
	ctx := context.Background()
	leak := `{"error":{"message":"invalid key sk-test-2b8e61c4d09f7a35e1 for data"}}`
	for _, status := range []int{400, 401, 403, 404, 429, 500, 529} {
		srv, _ := fakeAPI(t, status, leak)
		for _, p := range []Provider{
			&OpenAI{APIKey: providerTestKey, BaseURL: srv.URL, Client: NewExternalClient()},
			&Anthropic{APIKey: providerTestKey, BaseURL: srv.URL, Client: NewExternalClient()},
		} {
			_, err := p.Complete(ctx, providerReq)
			var pe *ProviderError
			if !errors.As(err, &pe) || strings.Contains(pe.Msg, "sk-test") || strings.Contains(pe.Msg, "data") || !strings.Contains(pe.Msg, "HTTP") {
				t.Errorf("%s %d: err = %v", p.Name(), status, err)
			}
		}
	}
}

func TestExternalClientDoesNotFollowRedirects(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	p := &OpenAI{APIKey: providerTestKey, BaseURL: srv.URL, Client: NewExternalClient()}
	if _, err := p.Complete(context.Background(), providerReq); err == nil || hit {
		t.Fatalf("リダイレクトに進んだ: err = %v, hit = %v", err, hit)
	}
}

func TestNewExternalProvider(t *testing.T) {
	c := NewExternalClient()
	if p, ok := newExternalProvider(ProviderOpenAI, "k", c).(*OpenAI); !ok || p.BaseURL != "https://api.openai.com/v1" {
		t.Errorf("openai: %+v", p)
	}
	if p, ok := newExternalProvider(ProviderAnthropic, "k", c).(*Anthropic); !ok || p.BaseURL != "https://api.anthropic.com/v1" {
		t.Errorf("anthropic: %+v", p)
	}
	if p := newExternalProvider(ProviderLocal, "k", c); p != nil {
		t.Errorf("local: %+v", p)
	}
}

func TestValidateAPIKeyAndConfig(t *testing.T) {
	for _, tt := range []struct {
		key string
		ok  bool
	}{
		{providerTestKey, true},
		{"short", false},
		{"sk-test-with space-0123456789", false},
		{"sk-test-あいうえお-0123456789abc", false},
		{strings.Repeat("a", 513), false},
	} {
		if (ValidateAPIKey(tt.key) == "") != tt.ok {
			t.Errorf("ValidateAPIKey(%q) ok want %v", tt.key, tt.ok)
		}
	}
	for _, tt := range []struct {
		provider, model string
		ok              bool
	}{
		{"openai", "gpt-5.1", true},
		{"anthropic", "claude-opus-5-5", true},
		{"local", "m", false},
		{"openai", "", false},
		{"openai", "../x", false},
		{"openai", "m m", false},
	} {
		if (ValidateExternalConfig(tt.provider, tt.model) == "") != tt.ok {
			t.Errorf("ValidateExternalConfig(%q, %q) ok want %v", tt.provider, tt.model, tt.ok)
		}
	}
}

func TestAPIKeyEnteredAtConfirm(t *testing.T) {
	ctx := context.Background()
	a, _, p, f := newExternal(t, "C1", "snippet")
	a.Secrets = fakeSecrets{} // 保存したキーは無い（資格情報ストアが使えない環境）
	var keys []string
	a.NewExternal = func(_, key string) Provider {
		keys = append(keys, key)
		return p
	}
	pv, err := a.PreviewExternal(ctx, f.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	// キーが無ければ確認を断り、プレビューは残す。
	if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, ""); !errors.Is(err, ErrAPIKeyMissing) {
		t.Fatalf("キーなし: err = %v", err)
	}
	if _, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "bad key"); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("形が不正: err = %v", err)
	}
	aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, providerTestKey)
	if err != nil {
		t.Fatal(err)
	}
	a.execute(ctx, aid)
	if len(keys) != 1 || keys[0] != providerTestKey || len(p.calls()) != 1 {
		t.Fatalf("入力したキーで送っていない: %d 回", len(keys))
	}
	// 送ったあとは、メモリにも残さない。
	if k := a.takeOneTimeKey(pv.Transmission.ID); k != "" {
		t.Fatal("入力したキーが残っている")
	}
	// DB とファイルにキーが残らない。
	var n int
	if err := rawDB(t, a).QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM settings WHERE value LIKE '%sk-test%') +
		(SELECT COUNT(*) FROM audit_logs WHERE detail LIKE '%sk-test%') +
		(SELECT COUNT(*) FROM ai_transmissions WHERE error LIKE '%sk-test%')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("DB にキーが残っている: %d, %v", n, err)
	}
}

// 入力したキーは、送る前に止まったときも、メモリに残さない（Issue #366）。
func TestAPIKeyEnteredAtConfirmDroppedWhenStopped(t *testing.T) {
	ctx := context.Background()
	stops := []struct {
		name string
		stop func(t *testing.T, a *Analyzer, aid, tid int64)
	}{
		{"外部送信を無効にした", func(t *testing.T, a *Analyzer, _, _ int64) {
			if err := a.SetExternalEnabled(ctx, false); err != nil {
				t.Fatal(err)
			}
		}},
		{"送る内容のファイルが書き換えられた", func(t *testing.T, a *Analyzer, _, tid int64) {
			if err := os.WriteFile(a.WS.TransmissionPath(1, tid), []byte(`{"system":"x","user":"leak"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"解析が待機中でなくなった", func(t *testing.T, a *Analyzer, aid, _ int64) {
			if _, err := rawDB(t, a).ExecContext(ctx, `UPDATE ai_analyses SET status = 'failed' WHERE id = ?`, aid); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, s := range stops {
		t.Run(s.name, func(t *testing.T) {
			a, _, p, f := newExternal(t, "C1", "snippet")
			a.Secrets = fakeSecrets{}
			a.NewExternal = func(_, _ string) Provider { return p }
			pv, err := a.PreviewExternal(ctx, f.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
			aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, providerTestKey)
			if err != nil {
				t.Fatal(err)
			}
			s.stop(t, a, aid, pv.Transmission.ID)
			a.execute(ctx, aid)
			if len(p.calls()) != 0 {
				t.Fatal("送った")
			}
			if k := a.takeOneTimeKey(pv.Transmission.ID); k != "" {
				t.Fatal("入力したキーがメモリに残っている")
			}
		})
	}
}

func TestSavedAPIKeyUsedAtSend(t *testing.T) {
	ctx := context.Background()
	a, _, _, f := newExternal(t, "C1", "snippet")
	keys := useExternal(t, a, &externalFake{fakeProvider: fakeProvider{text: validOutput(`[]`)}, name: "openai"}, "test-model")
	sendOnce(t, a, f)
	if len(*keys) != 1 || (*keys)[0] != testAPIKey {
		t.Fatalf("保存したキーで送っていない: %v", len(*keys))
	}
	// 送る直前にキーが消えていたら、送らない。
	a.Secrets = fakeSecrets{}
	pv, err := a.PreviewExternal(ctx, f.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := a.ConfirmExternal(ctx, f.ID, pv.Transmission.ID, 1, "")
	if !errors.Is(err, ErrAPIKeyMissing) || aid != 0 {
		t.Fatalf("err = %v", err)
	}
}
