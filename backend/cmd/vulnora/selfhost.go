package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/config"
	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// ②セルフホスト（Issue #88）の起動に関わる処理。

// baseURL は利用者がブラウザで開く URL。①は http://127.0.0.1:{port}、②は設定の公開の URL。
func baseURL(cfg config.Config) string {
	if pub := cfg.Public(); pub != nil {
		return pub.String()
	}
	return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Port))
}

func printSetupURL(cfg config.Config, code string) {
	fmt.Printf("\n最初のアカウント（管理者）を作ります。次の URL をブラウザで開いてください（10分以内、1回限り）:\n\n  %s/setup?code=%s\n\n", baseURL(cfg), code)
}

// secretKeyEnv は、②で秘密情報を暗号化する鍵を渡す環境変数。
const secretKeyEnv = "VULNORA_SECRET_KEY" //nolint:gosec // G101: 環境変数の名前で、鍵の値ではない

// loadSecretKey は、秘密情報（TOTP のキー。②と credentialStore=sealed では外部 AI の API キーも）を暗号化する鍵を返す。
// ①はデータ保存先の鍵ファイル（無ければ作る。Issue #81）。②はサーバーの設定で渡す鍵（環境変数が優先。無ければ設定の secretKeyFile）で、
// どちらも無ければエラーにする（要件定義書 v4 15章「秘密情報の置き場所」）。②では鍵を作らない。鍵の保管はサーバーを動かす人が行うため。
func loadSecretKey(cfg config.Config, ws *workspace.Workspace) ([]byte, error) {
	if !cfg.SelfHost() {
		return auth.LoadOrCreateSecretKey(ws.SecretKeyPath())
	}
	if v := os.Getenv(secretKeyEnv); v != "" {
		key, err := auth.ParseSecretKey(v)
		if err != nil {
			return nil, fmt.Errorf("環境変数 %s: %w", secretKeyEnv, err)
		}
		return key, nil
	}
	if cfg.SecretKeyFile != "" {
		return auth.ReadSecretKeyFile(cfg.SecretKeyFile)
	}
	return nil, fmt.Errorf("mode=selfhost では、秘密情報を暗号化する鍵が必要です。環境変数 %s か、設定の secretKeyFile で渡してください（作り方: openssl rand -hex 32）", secretKeyEnv)
}

// credentialStore は、外部 AI の API キーの保存先を返す。①は OS の資格情報ストア（Issue #73、#101）。
// ②と、①で credentialStore=sealed のとき（コンテナで動かすとき。Issue #445）は、鍵で暗号化して DB に置く（Issue #88）。
// そのときは、鍵の取り違えに起動時に気づけるよう、DB の暗号化した値がすべて復号できるかを確かめ、できなければ起動を止める
// （気づかないと、TOTP のログインや外部 AI への送信が、あとで失敗する）。
func credentialStore(ctx context.Context, cfg config.Config, ws *workspace.Workspace, st *store.Store, key []byte) (credential.Store, error) {
	if !cfg.SealedCredentials() {
		return credential.Keyring{}, nil
	}
	bad, err := credential.CheckKey(ctx, st, key)
	if err != nil {
		return nil, err
	}
	if bad > 0 && !cfg.SelfHost() {
		// ①の鍵はデータ保存先の secret-key。無くなると作り直すので、古い鍵で暗号化した値が読めなくなる。
		return nil, fmt.Errorf("DB の秘密情報 %d 件（外部 AI の API キーか TOTP のキー）を、鍵 %s で復号できません。"+
			"鍵が作り直されたか、別の鍵に替わった可能性があります。バックアップの secret-key を %s に戻してから起動してください。"+
			"戻せないときは、導入の文書の「鍵を戻せないとき」の手順に従ってください",
			bad, ws.SecretKeyPath(), ws.SecretKeyPath())
	}
	if bad > 0 {
		return nil, fmt.Errorf("DB の秘密情報 %d 件を、渡された鍵で復号できません。鍵が違う可能性があります。"+
			"①から移した DB なら `vulnora rotate-secret-key -old-key-file %s -new-key-file 新しい鍵のファイル` で暗号化し直してください",
			bad, ws.SecretKeyPath())
	}
	return credential.Sealed{DB: st, Key: key}, nil
}

// runRotateSecretKey は、②で秘密情報を暗号化する鍵を入れ替える（2026-11-13 に利用者と合意）。
// DB の暗号化した値（外部 AI の API キー、TOTP のキー）を、古い鍵で復号して新しい鍵で暗号化し直す。1つのトランザクションで行い、
// 1つでも古い鍵で復号できなければ何も変えない。動いているサーバーは古い鍵を持ち続けるので、サーバーを止めてから使う。
// ①から②に移すときは、-old-key-file にデータ保存先の secret-key を渡すと、TOTP のキーを②の鍵で暗号化し直せる。
func runRotateSecretKey(ctx context.Context, cfg config.Config, oldKeyFile, newKeyFile string) error {
	if !cfg.SelfHost() {
		return errors.New("rotate-secret-key は mode=selfhost の設定で使います")
	}
	if newKeyFile == "" {
		return errors.New("-new-key-file で新しい鍵のファイルを指定してください（作り方: openssl rand -hex 32 > new-key）")
	}
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	var oldKey []byte
	if oldKeyFile != "" {
		oldKey, err = auth.ReadSecretKeyFile(oldKeyFile)
	} else {
		oldKey, err = loadSecretKey(cfg, ws)
	}
	if err != nil {
		return err
	}
	newKey, err := auth.ReadSecretKeyFile(newKeyFile)
	if err != nil {
		return err
	}
	if bytes.Equal(oldKey, newKey) {
		return errors.New("新しい鍵が、いまの鍵と同じです")
	}
	// サーバーが動いていれば、待ち受けのポートが使われている。
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(cfg.ListenAddr, strconv.Itoa(cfg.Port)))
	if err != nil {
		return errors.New("サーバーが動いているようです（待ち受けのポートが使われています）。サーバーを止めてから実行してください")
	}
	_ = ln.Close()
	st, err := openStore(ctx, cfg, ws)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := credential.Rewrap(ctx, st, oldKey, newKey)
	if err != nil {
		return err
	}
	// 誰が実行したかは分からないので、利用者の番号は付けない。鍵の値は書かない。
	if err := st.AddAuditLog(ctx, "settings.secret_key_rotate", "settings", 0, fmt.Sprintf("count=%d", n)); err != nil {
		return err
	}
	fmt.Printf("\n秘密情報 %d 件を、新しい鍵で暗号化し直しました。\n", n)
	fmt.Printf("環境変数 %s か設定の secretKeyFile を新しい鍵に替えてから、サーバーを起動してください。"+
		"古い鍵は、その鍵で暗号化したバックアップを戻す予定が無ければ消してください。\n", secretKeyEnv)
	return nil
}

// databaseURLEnv は、PostgreSQL の接続先を渡す環境変数（Issue #89、#142）。
const databaseURLEnv = "VULNORA_DATABASE_URL"

// openStore は DB（PostgreSQL）を開く。接続先は、環境変数 VULNORA_DATABASE_URL か設定の databaseURLFile（Issue #89、#142）。
// 接続先はパスワードを含みうるので、エラーやログに出さない。
func openStore(ctx context.Context, cfg config.Config, ws *workspace.Workspace) (*store.Store, error) {
	// #142 より前の版は、データ保存先の vulnora.db（SQLite）に保存していた。中身は移さないので、残っていることだけを知らせる。
	if _, err := os.Stat(ws.LegacySQLitePath()); err == nil {
		slog.Warn("データ保存先に前の版の SQLite の DB（vulnora.db）が残っています。DB は PostgreSQL だけになり、このファイルは使いません。中身は移しません")
	}
	dsn := strings.TrimSpace(os.Getenv(databaseURLEnv))
	if dsn == "" && cfg.DatabaseURLFile != "" {
		b, err := os.ReadFile(cfg.DatabaseURLFile)
		if err != nil {
			return nil, fmt.Errorf("databaseURLFile を読めません: %w", err)
		}
		dsn = strings.TrimSpace(string(b))
	}
	if dsn == "" {
		return nil, fmt.Errorf("DB（PostgreSQL）の接続先（postgres://...）が必要です。環境変数 %s か、設定の databaseURLFile で渡してください", databaseURLEnv)
	}
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return nil, errors.New("PostgreSQL の接続先は postgres:// で始めてください")
	}
	return store.Open(ctx, dsn)
}
