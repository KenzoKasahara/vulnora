package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
)

// memCreds は資格情報ストアの代わり。fail なら消せない（資格情報ストアが使えない）。
type memCreds struct {
	m    map[string]string
	fail bool
}

func (c *memCreds) Get(ref string) (string, error) {
	v, ok := c.m[ref]
	if !ok {
		return "", credential.ErrNotFound
	}
	return v, nil
}

func (c *memCreds) Set(ref, v string) error { c.m[ref] = v; return nil }

func (c *memCreds) Delete(ref string) error {
	if c.fail {
		return credential.ErrUnavailable
	}
	if _, ok := c.m[ref]; !ok {
		return credential.ErrNotFound
	}
	delete(c.m, ref)
	return nil
}

// Issue #194: 前の版で保存した Git のトークンと settings の git.* を起動時に消す。ほかの秘密情報には触れない。
func TestRemoveLegacyGitTokens(t *testing.T) {
	// テスト用の無効な値。
	const (
		aiRef   = "ai-api-key:openai"
		refA    = legacyGitTokenPrefix + "github.com"
		refB    = legacyGitTokenPrefix + "gitlab.example.com"
		savedJS = `[{"host":"github.com","username":"x-access-token","credentialRef":"git-token:github.com","savedAt":"2026-11-12T00:00:00Z"},` +
			`{"host":"gitlab.example.com","username":"u","credentialRef":"git-token:gitlab.example.com","savedAt":"2026-11-12T00:00:00Z"},` +
			`{"host":"evil","username":"u","credentialRef":"ai-api-key:openai","savedAt":"2026-11-12T00:00:00Z"}]`
	)
	tests := []struct {
		name      string
		settings  map[string]string
		creds     map[string]string
		fail      bool
		wantCreds []string // 残る参照キー
		wantGone  bool     // settings の git.* が消えるか
	}{
		{
			name:      "トークンと設定を消す。git-token: で始まらない参照キーは消さない",
			settings:  map[string]string{legacyGitHostsSetting: `["github.com"]`, legacyGitTokensSetting: savedJS},
			creds:     map[string]string{refA: "t-3f9a1c", aiRef: "sk-test-5e2b7d"}, // refB は資格情報ストアに無い
			wantCreds: []string{aiRef},
			wantGone:  true,
		},
		{
			name:      "許可ホストの設定だけ",
			settings:  map[string]string{legacyGitHostsSetting: `["github.com"]`},
			creds:     map[string]string{aiRef: "sk-test-5e2b7d"},
			wantCreds: []string{aiRef},
			wantGone:  true,
		},
		{
			name:      "壊れた記録は設定だけ消す",
			settings:  map[string]string{legacyGitTokensSetting: `{`},
			creds:     map[string]string{aiRef: "sk-test-5e2b7d"},
			wantCreds: []string{aiRef},
			wantGone:  true,
		},
		{
			name:      "消せなければ設定を残して起動を続ける",
			settings:  map[string]string{legacyGitTokensSetting: savedJS},
			creds:     map[string]string{refA: "t-3f9a1c", refB: "t-8c4d2e"},
			fail:      true,
			wantCreds: []string{refA, refB},
			wantGone:  false,
		},
		{
			name:      "何も無い",
			creds:     map[string]string{aiRef: "sk-test-5e2b7d"},
			wantCreds: []string{aiRef},
			wantGone:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := storetest.Open(t, ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if len(tt.settings) > 0 {
				if err := st.SetSettings(ctx, tt.settings); err != nil {
					t.Fatal(err)
				}
			}
			// 消してはいけないほかの設定。
			if err := st.SetSettings(ctx, map[string]string{"ai.endpoint": "http://127.0.0.1:11434"}); err != nil {
				t.Fatal(err)
			}
			creds := &memCreds{m: tt.creds, fail: tt.fail}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			if err := removeLegacyGitTokens(ctx, st, creds, log); err != nil {
				t.Fatal(err)
			}

			if len(creds.m) != len(tt.wantCreds) {
				t.Fatalf("残った資格情報 = %v, want %v", creds.m, tt.wantCreds)
			}
			for _, ref := range tt.wantCreds {
				if _, ok := creds.m[ref]; !ok {
					t.Fatalf("%s が消えた（残った資格情報 = %v）", ref, creds.m)
				}
			}
			for _, k := range []string{legacyGitHostsSetting, legacyGitTokensSetting} {
				_, ok, err := st.GetSetting(ctx, k)
				if err != nil {
					t.Fatal(err)
				}
				if had := tt.settings[k] != ""; tt.wantGone && ok || !tt.wantGone && had && !ok {
					t.Fatalf("%s: 残っている = %v, 消えるはず = %v", k, ok, tt.wantGone)
				}
			}
			if _, ok, _ := st.GetSetting(ctx, "ai.endpoint"); !ok {
				t.Fatal("ほかの設定が消えた")
			}

			// 2回目の起動でも失敗しない（消せたものは、もう何もしない）。
			if err := removeLegacyGitTokens(ctx, st, creds, log); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Issue #194: ②の credentials に残った git-token: の行は、settings から参照されていなくても消す。ほかの行は消さない。
func TestRemoveLegacyGitTokensSweepsCredentials(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// 値は暗号文の代わりのテスト用の無効な値。settings には記録が無い（前の版で記録に失敗した場合など）。
	rows := map[string]string{ //nolint:gosec // G101: 参照キーと、テスト用に作った無効な値
		legacyGitTokenPrefix + "github.com": "sealed-7a1f",
		"ai-api-key:anthropic":              "sealed-3c9e",
		"xgit-token:other":                  "sealed-5d2b",
	}
	for ref, v := range rows {
		if err := st.PutCredential(ctx, ref, v); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := removeLegacyGitTokens(ctx, st, &memCreds{m: map[string]string{}}, log); err != nil {
		t.Fatal(err)
	}
	for ref := range rows {
		_, err := st.GetCredential(ctx, ref)
		gone := errors.Is(err, store.ErrNotFound)
		if err != nil && !gone {
			t.Fatal(err)
		}
		if want := ref == legacyGitTokenPrefix+"github.com"; gone != want {
			t.Fatalf("%s: 消えた = %v, want %v", ref, gone, want)
		}
	}
}
