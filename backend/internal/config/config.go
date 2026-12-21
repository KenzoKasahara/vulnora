// Package config は起動に必要な設定（データ保存先、待ち受け、ツールのパス）を設定ファイルから読む。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Config は起動に必要な設定。
type Config struct {
	DataDir    string `json:"dataDir"`
	Port       int    `json:"port"`
	DockerPath string `json:"dockerPath"`
	// ListenAddr は待ち受けるアドレス。既定は 127.0.0.1。
	// 0.0.0.0 はアプリをコンテナで動かす場合だけ使え、ホストへの公開は 127.0.0.1:{port}:{port} に限る（要件定義書 v3「ホスティング先」）。
	ListenAddr string `json:"listenAddr"`
	// DataVolume はアプリをコンテナで動かすときの、データ保存先の名前付きボリューム。
	// スキャン用コンテナにはこのボリュームの一部をマウントする。ホストで動かすときは空にする。
	DataVolume string `json:"dataVolume"`
	// Mode は提供の形。空か local なら①ローカル、selfhost なら②セルフホスト（Issue #88）。
	Mode string `json:"mode"`
	// PublicURL は、②で利用者がブラウザで開く URL（https のみ）。受け付ける Host と Origin はこれだけにする。
	// TLS はリバースプロキシで終端する（要件定義書 v4「TLS（HTTPS）」）。①では空にする。
	PublicURL string `json:"publicURL"`
	// SecretKeyFile は、②で秘密情報を暗号化する鍵（32 バイトを16進数で書いたもの）のファイル。
	// 環境変数 VULNORA_SECRET_KEY があれば、そちらを使う。①では空にする（データ保存先の鍵ファイルを使う）。
	SecretKeyFile string `json:"secretKeyFile"`
	// DatabaseURLFile は、PostgreSQL の接続先（postgres://...）を書いたファイル（Issue #89、#142。DB は PostgreSQL だけ）。
	// 接続先はパスワードを含みうるので設定ファイルには書かず、環境変数 VULNORA_DATABASE_URL か、このファイルで渡す。
	// 環境変数があれば、そちらを使う。
	DatabaseURLFile string `json:"databaseURLFile"`
	// LegacyDatabase は、前の版の database（sqlite か postgres）。使わない。sqlite のままの設定を止めるためだけに読む。
	LegacyDatabase string `json:"database"`
	// CredentialStore は、外部 AI の API キーの保存先（Issue #445）。空か keyring なら OS の資格情報ストア、
	// sealed なら秘密情報を暗号化する鍵（①はデータ保存先の secret-key）で暗号化して DB に置く。
	// ①をコンテナで動かすとき（コンテナの中には資格情報ストアが無い）に sealed にする。コンテナの外の①では起動を止める
	// （cmd/vulnora の checkContainerOnly）。②は常に暗号化して DB に置く。
	CredentialStore string `json:"credentialStore"`
	// LogFormat はアプリケーションログの形式（Issue #329）。空か text ならテキスト、json なら1行1つの JSON（JSONL）。
	// 出力先はどちらも標準エラー出力で、集めるのは動かす側に任せる。
	LogFormat string `json:"logFormat"`
}

// アプリケーションログの形式（Issue #329）。
const (
	LogFormatText = "text"
	LogFormatJSON = "json"
)

// 提供の形（Issue #88）。
const (
	ModeLocal    = "local"
	ModeSelfHost = "selfhost"
)

// SelfHost は②セルフホストで動かすかを返す。
func (c Config) SelfHost() bool { return c.Mode == ModeSelfHost }

// 外部 AI の API キーの保存先（Issue #445）。
const (
	CredentialKeyring = "keyring"
	CredentialSealed  = "sealed"
)

// SealedCredentials は、API キーを暗号化して DB に置くかを返す（②と、①で credentialStore=sealed のとき）。
func (c Config) SealedCredentials() bool {
	return c.SelfHost() || c.CredentialStore == CredentialSealed
}

// Public は②の公開の URL を返す。①では nil。Validate を通った設定でだけ呼ぶ。
func (c Config) Public() *url.URL {
	if !c.SelfHost() {
		return nil
	}
	u, err := parsePublicURL(c.PublicURL)
	if err != nil {
		return nil
	}
	return u
}

// parsePublicURL は公開の URL を確かめ、ホストを小文字にして返す。https で、パス（/ 以外）、クエリ、利用者の情報を持たないこと。
func parsePublicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("publicURL の形式が不正です")
	}
	if u.Scheme != "https" {
		return nil, errors.New("publicURL は https:// で始めてください（TLS なしで公開する設定では起動しません。TLS はリバースプロキシで終端します）")
	}
	if u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("publicURL は https://ホスト名[:ポート] の形にしてください（パスやクエリは付けられません）")
	}
	return &url.URL{Scheme: "https", Host: strings.ToLower(u.Host)}, nil
}

// 許可する待ち受けアドレス。
const (
	ListenLocal     = "127.0.0.1"
	ListenContainer = "0.0.0.0"
)

var volumeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// Default は既定値を返す。データ保存先はユーザーのホーム配下に置き、本人だけが読み書きできるようにする。
func Default() (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Config{}, err
	}
	return Config{
		DataDir:    filepath.Join(home, ".vulnora"),
		Port:       8765,
		DockerPath: "docker",
		ListenAddr: ListenLocal,
	}, nil
}

// DefaultPath は設定ファイルの既定の場所。
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vulnora", "config.json"), nil
}

// Load は設定ファイルを読む。required が false でファイルが無ければ既定値を返す。
func Load(path string, required bool) (Config, error) {
	c, err := Default()
	if err != nil {
		return Config{}, err
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: 設定ファイルのパスは起動した本人が環境変数か既定値で指定する
	if errors.Is(err, fs.ErrNotExist) && !required {
		return c, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	return c, c.Validate()
}

// Validate は値を確かめる。
func (c Config) Validate() error {
	if c.DataDir == "" {
		return errors.New("dataDir が空です")
	}
	if c.Port < 1024 || c.Port > 65535 {
		return errors.New("port は 1024〜65535 にしてください")
	}
	if c.DockerPath == "" {
		return errors.New("dockerPath が空です")
	}
	switch c.Mode {
	case "", ModeLocal:
		if c.ListenAddr != ListenLocal && c.ListenAddr != ListenContainer {
			return errors.New("listenAddr は 127.0.0.1 か 0.0.0.0（コンテナ内のみ）にしてください。ほかのアドレスで待ち受けるのは mode=selfhost のときだけです")
		}
		if c.PublicURL != "" || c.SecretKeyFile != "" {
			return errors.New("publicURL と secretKeyFile は mode=selfhost のときだけ使えます")
		}
	case ModeSelfHost:
		if net.ParseIP(c.ListenAddr) == nil {
			return errors.New("listenAddr は IP アドレスにしてください")
		}
		if c.PublicURL == "" {
			return errors.New("mode=selfhost では publicURL（利用者が開く https:// の URL）が必要です")
		}
		if _, err := parsePublicURL(c.PublicURL); err != nil {
			return err
		}
	default:
		return errors.New("mode は local か selfhost にしてください")
	}
	switch c.CredentialStore {
	case "", CredentialSealed:
	case CredentialKeyring:
		if c.SelfHost() {
			return errors.New("mode=selfhost では credentialStore=keyring は使えません（サーバーには OS の資格情報ストアがありません）。credentialStore を消してください")
		}
	default:
		return errors.New("credentialStore は keyring か sealed にしてください")
	}
	// database は SQLite と PostgreSQL を選んでいた項目（#142 で PostgreSQL だけにした）。sqlite のままの設定に気づけるよう、止める。
	if c.LegacyDatabase != "" && c.LegacyDatabase != "postgres" {
		return errors.New("database=sqlite は使えなくなりました。DB は PostgreSQL だけです（docs/selfhost.md）。設定から database を消してください")
	}
	if c.DataVolume != "" && !volumeName.MatchString(c.DataVolume) {
		return errors.New("dataVolume の名前が不正です")
	}
	switch c.LogFormat {
	case "", LogFormatText, LogFormatJSON:
	default:
		return errors.New("logFormat は text か json にしてください")
	}
	return nil
}
