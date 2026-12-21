package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/config"
	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/pgtest"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func writeKey(t *testing.T, hexKey string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// freePort は、いま使われていないポートを返す。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func selfHostConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{DataDir: filepath.Join(t.TempDir(), "data"), Port: freePort(t), ListenAddr: "127.0.0.1",
		Mode: config.ModeSelfHost, PublicURL: "https://vulnora.example.com"}
}

func TestLoadSecretKey(t *testing.T) {
	envKey, fileKey := randomHexKey(t), randomHexKey(t)
	filePath := writeKey(t, fileKey)
	tests := []struct {
		name    string
		env     string
		file    string
		want    string
		wantErr string
	}{
		{"環境変数が優先", envKey, filePath, envKey, ""},
		{"環境変数が無ければファイル", "", filePath, fileKey, ""},
		{"どちらも無ければ起動しない", "", "", "", "鍵が必要です"},
		{"環境変数の形式が不正", "abcd", "", "", "VULNORA_SECRET_KEY"},
		{"ファイルが無い", "", filepath.Join(t.TempDir(), "missing"), "", "鍵ファイルを読めません"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(secretKeyEnv, tt.env)
			cfg := selfHostConfig(t)
			cfg.SecretKeyFile = tt.file
			ws, err := workspace.New(cfg.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			key, err := loadSecretKey(cfg, ws)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), envKey) {
					t.Fatal("エラーに鍵の値が入っている")
				}
				return
			}
			if err != nil || hex.EncodeToString(key) != tt.want {
				t.Fatalf("key = %x, err = %v", key, err)
			}
			// ②では、データ保存先に鍵ファイルを作らない。
			if _, err := os.Stat(ws.SecretKeyPath()); !os.IsNotExist(err) {
				t.Fatalf("②でデータ保存先に鍵ファイルを作った: %v", err)
			}
		})
	}
}

func TestRotateSecretKey(t *testing.T) {
	ctx := context.Background()
	oldHex, newHex := randomHexKey(t), randomHexKey(t)
	oldPath, newPath := writeKey(t, oldHex), writeKey(t, newHex)
	cfg := selfHostConfig(t)
	cfg.SecretKeyFile = oldPath
	t.Setenv(secretKeyEnv, "")
	dsn := pgtest.SchemaDSN(t)
	t.Setenv(databaseURLEnv, dsn)

	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, _ := hex.DecodeString(oldHex)
	newKey, _ := hex.DecodeString(newHex)
	if err := (credential.Sealed{DB: st, Key: oldKey}).Set("git-token:github.com", "ghp_T3stOnlyR4nd0m"); err != nil {
		t.Fatal(err)
	}
	st.Close()

	t.Run("①の設定では使えない", func(t *testing.T) {
		local := config.Config{DataDir: cfg.DataDir, Port: cfg.Port, ListenAddr: "127.0.0.1"}
		if err := runRotateSecretKey(ctx, local, "", newPath); err == nil {
			t.Fatal("①で動いた")
		}
	})
	t.Run("新しい鍵の指定が要る", func(t *testing.T) {
		if err := runRotateSecretKey(ctx, cfg, "", ""); err == nil {
			t.Fatal("新しい鍵なしで動いた")
		}
	})
	t.Run("同じ鍵には入れ替えない", func(t *testing.T) {
		if err := runRotateSecretKey(ctx, cfg, "", oldPath); err == nil {
			t.Fatal("同じ鍵で動いた")
		}
	})
	t.Run("サーバーが動いていれば断る", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(cfg.ListenAddr, strconv.Itoa(cfg.Port)))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := runRotateSecretKey(ctx, cfg, "", newPath); err == nil || !strings.Contains(err.Error(), "サーバーが動いている") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("入れ替える", func(t *testing.T) {
		if err := runRotateSecretKey(ctx, cfg, "", newPath); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if v, err := (credential.Sealed{DB: st, Key: newKey}).Get("git-token:github.com"); err != nil || v != "ghp_T3stOnlyR4nd0m" {
			t.Fatalf("新しい鍵で読めない: %q, %v", v, err)
		}
		// 新しい鍵で起動すれば通り、古い鍵のままなら起動を断る。
		if _, err := credentialStore(ctx, cfg, ws, st, newKey); err != nil {
			t.Fatalf("新しい鍵での起動: %v", err)
		}
		if _, err := credentialStore(ctx, cfg, ws, st, oldKey); err == nil {
			t.Fatal("古い鍵のままで起動できた")
		}
	})
}

func TestOpenStoreConfig(t *testing.T) {
	ctx := context.Background()
	urlFile := filepath.Join(t.TempDir(), "db-url")
	if err := os.WriteFile(urlFile, []byte("mysql://x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		env     string
		file    string
		wantErr string
	}{
		{"接続先が無ければ開かない", "", "", "接続先（postgres://...）が必要です"},
		{"postgres:// でなければ開かない（環境変数）", "mysql://u:p@h/db", "", "postgres:// で始めて"},
		{"postgres:// でなければ開かない（ファイル）", "", urlFile, "postgres:// で始めて"},
		{"ファイルが無い", "", filepath.Join(t.TempDir(), "missing"), "databaseURLFile を読めません"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(databaseURLEnv, tt.env)
			cfg := selfHostConfig(t)
			cfg.DatabaseURLFile = tt.file
			ws, err := workspace.New(cfg.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			_, err = openStore(ctx, cfg, ws)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "u:p@") {
				t.Fatal("エラーに接続先（パスワード）が入っている")
			}
		})
	}
	t.Run("前の版の SQLite の DB が残っていても開く", func(t *testing.T) {
		t.Setenv(databaseURLEnv, pgtest.SchemaDSN(t))
		cfg := selfHostConfig(t)
		ws, err := workspace.New(cfg.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ws.LegacySQLitePath(), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := openStore(ctx, cfg, ws)
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		// 前の版の DB は消さない（利用者が自分で消す）。
		if _, err := os.Stat(ws.LegacySQLitePath()); err != nil {
			t.Fatal(err)
		}
	})
}

// ①をコンテナで動かすとき（credentialStore=sealed。Issue #445）は、データ保存先の鍵で暗号化して DB に置き、
// 鍵が合わなければ起動を止める。既定の①は OS の資格情報ストアのままで、DB の値は確かめない。
func TestCredentialStoreLocal(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.SchemaDSN(t)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := config.Config{DataDir: filepath.Join(t.TempDir(), "data"), Port: freePort(t), ListenAddr: config.ListenContainer}
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := loadSecretKey(cfg, ws) // ①はデータ保存先の secret-key（無ければ作る）
	if err != nil {
		t.Fatal(err)
	}
	other, _ := hex.DecodeString(randomHexKey(t))
	if err := (credential.Sealed{DB: st, Key: key}).Set("ai-api-key:anthropic", "sk-ant-T3stOnlyR4nd0mValue"); err != nil {
		t.Fatal(err)
	}

	t.Run("既定は OS の資格情報ストア", func(t *testing.T) {
		c, err := credentialStore(ctx, cfg, ws, st, other) // 鍵が合わなくても確かめない
		if err != nil {
			t.Fatal(err)
		}
		if credential.KindOf(c) != credential.KindKeyring {
			t.Fatalf("kind = %s", credential.KindOf(c))
		}
	})
	sealedCfg := cfg
	sealedCfg.CredentialStore = config.CredentialSealed
	t.Run("sealed は暗号化して DB に置く", func(t *testing.T) {
		c, err := credentialStore(ctx, sealedCfg, ws, st, key)
		if err != nil {
			t.Fatal(err)
		}
		if credential.KindOf(c) != credential.KindSealed {
			t.Fatalf("kind = %s", credential.KindOf(c))
		}
		if v, err := c.Get("ai-api-key:anthropic"); err != nil || v != "sk-ant-T3stOnlyR4nd0mValue" {
			t.Fatalf("読めない: %v", err)
		}
	})
	t.Run("鍵が合わなければ起動を止め、secret-key を戻すよう案内する", func(t *testing.T) {
		_, err := credentialStore(ctx, sealedCfg, ws, st, other)
		if err == nil {
			t.Fatal("鍵が合わないのに起動できた")
		}
		if msg := err.Error(); !strings.Contains(msg, ws.SecretKeyPath()) || !strings.Contains(msg, "バックアップ") || strings.Contains(msg, "sk-ant-") {
			t.Fatalf("err = %v", err)
		}
	})
}

// ①でコンテナの中でだけ使える設定を、ホストでは断る（Issue #445）。
func TestCheckContainerOnly(t *testing.T) {
	host := config.Config{ListenAddr: config.ListenLocal}
	tests := []struct {
		name        string
		cfg         config.Config
		inContainer bool
		wantErr     string
	}{
		{"ホストの既定", host, false, ""},
		{"ホストで 0.0.0.0", config.Config{ListenAddr: config.ListenContainer}, false, "listenAddr=0.0.0.0"},
		{"ホストで sealed", config.Config{ListenAddr: config.ListenLocal, CredentialStore: config.CredentialSealed}, false, "credentialStore=sealed"},
		{"ホストで keyring", config.Config{ListenAddr: config.ListenLocal, CredentialStore: config.CredentialKeyring}, false, ""},
		{"コンテナで 0.0.0.0 と sealed", config.Config{ListenAddr: config.ListenContainer, CredentialStore: config.CredentialSealed}, true, ""},
		{"②は対象外", config.Config{Mode: config.ModeSelfHost, ListenAddr: config.ListenContainer}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkContainerOnly(tt.cfg, tt.inContainer)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
