// Package auth はログインの部品を扱う（要件定義書 v4「ログイン」「認証方式」「セッション管理」）。
//
//   - パスワード: Argon2id でのハッシュ化と検証、長さとよく使われるものの確認（password.go）
//   - ログインの失敗が続いたときの待ち時間（throttle.go）
//   - セッションと API トークンの値: ランダムに作り、DB には SHA-256 だけを置く
//   - 最初のアカウント用のコード: 起動時と `vulnora setup-url` の実行時に発行する1回限りのコード。
//     表示する URL に載せ、画面はこれと引き換えに最初のアカウント（管理者）を作る。
//     同じ PC やネットワークのほかの人に、先にアカウントを作られないようにするため
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// APITokenPrefix は API トークンの先頭に付ける文字列。漏れたときに、何のトークンかが分かるようにする。
const APITokenPrefix = "vln_"

// NewToken は、セッションや API トークンに使うランダムな値（256 ビット）を返す。
func NewToken() (string, error) {
	return randomHex(32)
}

// HashToken は、セッションや API トークンの値の SHA-256 を返す。DB にはこれだけを置く。
// 値は十分に長いランダムな値なので、パスワードのような遅いハッシュは要らない。
func HashToken(token string) string {
	return hashCode(token)
}

// Equal は2つの値を定数時間で比較する。
func Equal(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// SetupCodes は、最初のアカウント用の1回限りのコードを、データ保存先のファイルで管理する。
//
// サーバーの起動時だけでなく、別のプロセス（`vulnora setup-url`）からもコードを発行できるようにするため、
// メモリではなくファイルに置く。ファイルにはコードの SHA-256 と期限だけを書き、コードそのものは残さない。
// 新しく発行すると前のコードは無効になる。
type SetupCodes struct {
	path string
	ttl  time.Duration
	mu   sync.Mutex
	now  func() time.Time
}

type setupRecord struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// NewSetupCodes は path のファイルでコードを管理する。コードは ttl の間だけ有効。
func NewSetupCodes(path string, ttl time.Duration) *SetupCodes {
	return &SetupCodes{path: path, ttl: ttl, now: time.Now}
}

// Issue は新しいコードを発行して返す。前のコードは無効になる。
func (l *SetupCodes) Issue() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	code, err := randomHex(16)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(setupRecord{Hash: hashCode(code), Expires: l.now().Add(l.ttl).UTC()})
	if err != nil {
		return "", err
	}
	// 書きかけのファイルを読ませないよう、一時ファイルに書いてから置き換える。CreateTemp は 0600 で作る。
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".setup-code-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), l.path); err != nil {
		return "", err
	}
	return code, nil
}

// Redeem はコードを検証し、正しければファイルを消して使用済みにする。
func (l *SetupCodes) Redeem(code string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if code == "" {
		return false
	}
	b, err := os.ReadFile(l.path)
	if err != nil {
		return false
	}
	var rec setupRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return false
	}
	if l.now().After(rec.Expires) {
		_ = os.Remove(l.path)
		return false
	}
	if !Equal(hashCode(code), rec.Hash) {
		return false
	}
	// 消せなかったら再利用されうるため、通さない。
	return os.Remove(l.path) == nil
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
