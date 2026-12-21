package scan

import "strings"

// docker CLI に渡す環境変数（Issue #446）。
//
// docker CLI は、アプリの環境変数を引き継ぐと、それを自分が起動するプログラム（docker pull のときの資格情報ヘルパーなど）にも渡す。
// ②で VULNORA_SECRET_KEY を環境変数で渡すと、鍵がアプリの外のプログラムまで届いてしまう。そこで、docker CLI が動くのに
// 要る名前だけを渡す。VULNORA_ で始まるもの（鍵、DB の接続先）と、プロキシ（HTTP_PROXY など）は渡さない。
// イメージを取得するのは Docker のデーモンで、デーモンは自分のプロキシ設定を使うので、update-db には影響しない。
// DOCKER_HOST=ssh:// の構成は対象外（SSH_AUTH_SOCK を渡さない）。

// dockerEnvCommon は、どの OS でも渡す名前。
var dockerEnvCommon = []string{
	"PATH", "HOME", "TMPDIR",
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
	// docker pull のときに docker CLI が呼ぶ資格情報ヘルパー（pass など）が使うもの。ユーザー名と場所だけで、秘密情報は運ばない。
	// 渡さないとヘルパーが失敗し、公開イメージの取得まで止まることがある。
	"USER", "LOGNAME", "GNUPGHOME", "PASSWORD_STORE_DIR",
}

// dockerEnvByOS は、OS ごとに足す名前。
var dockerEnvByOS = map[string][]string{
	// rootless の Docker のソケットの場所と、資格情報ヘルパー（secretservice）が使うセッションのバスの場所。
	"linux": {"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"},
	// Windows のプロセスが動くのに要るものと、docker CLI が設定と一時ファイルの場所を決めるのに使うもの。
	"windows": {
		"SystemRoot", "SystemDrive", "windir", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "TEMP", "TMP", "PATHEXT",
	},
}

// allowedEnv は、environ（KEY=VALUE の並び）から、docker CLI に渡してよいものだけを返す。
// Windows では名前の大文字・小文字を区別しない。返す値は nil にしない（exec.Cmd は Env が nil だと親の環境変数をすべて引き継ぐため）。
func allowedEnv(environ []string, goos string) []string {
	allow := map[string]bool{}
	norm := func(k string) string {
		if goos == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	for _, k := range dockerEnvCommon {
		allow[norm(k)] = true
	}
	for _, k := range dockerEnvByOS[goos] {
		allow[norm(k)] = true
	}
	out := []string{}
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		if allow[norm(k)] {
			out = append(out, kv)
		}
	}
	return out
}
