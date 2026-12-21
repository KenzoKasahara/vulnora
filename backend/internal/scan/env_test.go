package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
)

// randomKey は、テストで使う鍵（ランダムに作った無効な値。16進数の 64 文字）を返す。
func randomKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestAllowedEnv(t *testing.T) {
	secret := "VULNORA_SECRET_KEY=" + randomKey(t)
	environ := []string{
		"PATH=/usr/bin",
		"HOME=/home/u",
		"DOCKER_HOST=tcp://docker-proxy:2375",
		"DOCKER_CONFIG=/home/u/.docker",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
		"USER=u",
		"GNUPGHOME=/home/u/.gnupg",
		secret,
		"VULNORA_DATABASE_URL=postgres://vulnora@postgres:5432/vulnora",
		"HTTP_PROXY=http://proxy:3128",
		"https_proxy=http://proxy:3128",
		"SSH_AUTH_SOCK=/tmp/agent.sock",
		"AWS_SECRET_ACCESS_KEY=x",
		"SystemRoot=C:\\Windows",
		"Path=C:\\Windows",
		"=C:=C:\\work", // Windows のカレントディレクトリの記録。名前が空なので渡さない
		"broken",
	}
	tests := []struct {
		name string
		goos string
		want []string
	}{
		{"linux", "linux", []string{
			"PATH=/usr/bin", "HOME=/home/u", "DOCKER_HOST=tcp://docker-proxy:2375", "DOCKER_CONFIG=/home/u/.docker",
			"XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
			"USER=u", "GNUPGHOME=/home/u/.gnupg",
		}},
		{"macOS は XDG_RUNTIME_DIR と DBUS を渡さない", "darwin", []string{
			"PATH=/usr/bin", "HOME=/home/u", "DOCKER_HOST=tcp://docker-proxy:2375", "DOCKER_CONFIG=/home/u/.docker",
			"USER=u", "GNUPGHOME=/home/u/.gnupg",
		}},
		{"windows は大文字・小文字を区別しない", "windows", []string{
			"PATH=/usr/bin", "HOME=/home/u", "DOCKER_HOST=tcp://docker-proxy:2375", "DOCKER_CONFIG=/home/u/.docker",
			"USER=u", "GNUPGHOME=/home/u/.gnupg",
			"SystemRoot=C:\\Windows", "Path=C:\\Windows",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := allowedEnv(environ, tt.goos)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("allowedEnv() = %q, want %q", got, tt.want)
			}
		})
	}
	// 何も許されないときも nil にしない（nil だと exec.Cmd が親の環境変数をすべて引き継ぐ）。
	if got := allowedEnv([]string{secret}, "linux"); got == nil || len(got) != 0 {
		t.Fatalf("空のとき = %#v", got)
	}
}

// helperEnvArg を引数に付けてテストのバイナリを起動すると、TestExecRunnerHelper が環境変数を出力して終わる。
const helperEnvArg = "vulnora-helper-print-env"

func TestExecRunnerHelper(t *testing.T) {
	if !slices.Contains(os.Args, helperEnvArg) {
		t.Skip("子プロセスとして起動したときだけ動く")
	}
	os.Stdout.WriteString(strings.Join(os.Environ(), "\n"))
	os.Exit(0)
}

// ExecRunner が起動する子プロセスに、鍵やプロキシの環境変数が届かないこと（Issue #446）。
func TestExecRunnerEnv(t *testing.T) {
	t.Setenv("VULNORA_SECRET_KEY", randomKey(t))
	t.Setenv("HTTP_PROXY", "http://proxy:3128")
	t.Setenv("DOCKER_HOST", "tcp://docker-proxy:2375")
	res, err := ExecRunner{}.Run(context.Background(), os.Args[0], []string{"-test.run=^TestExecRunnerHelper$", "--", helperEnvArg})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("子プロセス: %v, exit %d, stderr %q", err, res.ExitCode, res.Stderr)
	}
	env := strings.Split(res.Stdout, "\n")
	if !slices.Contains(env, "DOCKER_HOST=tcp://docker-proxy:2375") {
		t.Fatalf("DOCKER_HOST が届かない: %q", env)
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(k), "VULNORA_") || strings.EqualFold(k, "HTTP_PROXY") {
			t.Fatalf("渡さない環境変数が届いた: %s", k)
		}
	}
}
