package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidate(t *testing.T) {
	tests := []struct {
		name string
		json string
		ok   bool
	}{
		{"既定値", `{}`, true},
		{"コンテナ用", `{"listenAddr":"0.0.0.0","dataVolume":"vulnora-data"}`, true},
		{"任意のアドレスは不可", `{"listenAddr":"192.168.1.10"}`, false},
		{"空のアドレスは不可", `{"listenAddr":""}`, false},
		{"ボリューム名に区切り文字", `{"dataVolume":"a,source=/"}`, false},
		{"特権ポート", `{"port":80}`, false},
		// Git の URL からの取り込みは #194 で削除した。前の版の gitPath と sshPath が残っていても起動できる（値は使わない）。
		{"前の版の gitPath と sshPath は読み流す", `{"gitPath":"git","sshPath":"$(touch x)"}`, true},
		// ②セルフホスト（Issue #88）
		{"selfhost", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://vulnora.example.com"}`, true},
		{"selfhost（ポートと末尾の /）", `{"mode":"selfhost","listenAddr":"10.0.0.5","publicURL":"https://vulnora.example.com:8443/"}`, true},
		{"selfhost で publicURL なし", `{"mode":"selfhost","listenAddr":"0.0.0.0"}`, false},
		{"selfhost で http（TLS なしの公開）", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"http://vulnora.example.com"}`, false},
		{"selfhost で publicURL にパス", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://example.com/vulnora"}`, false},
		{"selfhost で publicURL にクエリ", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://example.com/?a=1"}`, false},
		{"selfhost で publicURL に利用者の情報", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://u:p@example.com"}`, false},
		{"selfhost で listenAddr がホスト名", `{"mode":"selfhost","listenAddr":"example.com","publicURL":"https://example.com"}`, false},
		{"local で publicURL", `{"publicURL":"https://example.com"}`, false},
		{"local で secretKeyFile", `{"secretKeyFile":"/run/secrets/key"}`, false},
		{"不明な mode", `{"mode":"saas"}`, false},
		// PostgreSQL（Issue #89）
		{"selfhost で databaseURLFile", `{"mode":"selfhost","listenAddr":"127.0.0.1","publicURL":"https://example.com","databaseURLFile":"/run/secrets/db-url"}`, true},
		{"local で databaseURLFile", `{"databaseURLFile":"/run/secrets/db-url"}`, true},
		{"前の版の database=postgres は読み流す", `{"database":"postgres"}`, true},
		{"database=sqlite は止める（#142）", `{"database":"sqlite"}`, false},
		{"不明な database", `{"database":"mysql"}`, false},
		// API キーの保存先（Issue #445）
		{"local で credentialStore=keyring", `{"credentialStore":"keyring"}`, true},
		{"local で credentialStore=sealed（コンテナ）", `{"listenAddr":"0.0.0.0","credentialStore":"sealed"}`, true},
		{"selfhost で credentialStore=sealed", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://example.com","credentialStore":"sealed"}`, true},
		{"selfhost で credentialStore=keyring は不可", `{"mode":"selfhost","listenAddr":"0.0.0.0","publicURL":"https://example.com","credentialStore":"keyring"}`, false},
		{"不明な credentialStore", `{"credentialStore":"env"}`, false},
		// ログの形式（Issue #329）
		{"logFormat=text", `{"logFormat":"text"}`, true},
		{"logFormat=json", `{"logFormat":"json"}`, true},
		{"logFormat は大文字を受け付けない", `{"logFormat":"JSON"}`, false},
		{"不明な logFormat", `{"logFormat":"jsonl"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(p, []byte(tt.json), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(p, true)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, ok = %v", err, tt.ok)
			}
			if tt.name == "既定値" && c.ListenAddr != ListenLocal {
				t.Fatalf("既定の待ち受けが 127.0.0.1 でない: %q", c.ListenAddr)
			}
		})
	}
}

func TestSealedCredentials(t *testing.T) {
	tests := []struct {
		name string
		c    Config
		want bool
	}{
		{"①の既定", Config{}, false},
		{"①で keyring", Config{CredentialStore: CredentialKeyring}, false},
		{"①で sealed", Config{CredentialStore: CredentialSealed}, true},
		{"②は常に", Config{Mode: ModeSelfHost}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.c.SealedCredentials(); got != tt.want {
				t.Fatalf("SealedCredentials() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPublic(t *testing.T) {
	tests := []struct {
		name string
		c    Config
		want string
	}{
		{"local は nil", Config{}, ""},
		{"ホストを小文字にし、末尾の / を落とす", Config{Mode: ModeSelfHost, PublicURL: "https://Vulnora.Example.com/"}, "https://vulnora.example.com"},
		{"ポートを残す", Config{Mode: ModeSelfHost, PublicURL: "https://example.com:8443"}, "https://example.com:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := tt.c.Public()
			got := ""
			if u != nil {
				got = u.String()
			}
			if got != tt.want {
				t.Fatalf("Public() = %q, want %q", got, tt.want)
			}
		})
	}
}
