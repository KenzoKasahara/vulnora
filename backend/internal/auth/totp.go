package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: TOTP（RFC 6238）の既定は HMAC-SHA-1。認証アプリが確実に対応しているのはこれだけ。衝突耐性には依存しない
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// 多要素認証（TOTP。Issue #81。要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
// RFC 6238 の既定（HMAC-SHA-1、6桁、30秒）を使う。ほとんどの認証アプリが、これだけに対応しているため。

const (
	totpDigits = 6
	totpPeriod = 30 * time.Second
	// totpSecretLen は、キーの長さ（160 ビット。RFC 4226 の推奨）。
	totpSecretLen = 20
	// totpSkew は、前後に許すずれ（時間の区切りの数）。端末の時計のずれと、入力にかかる時間のため。
	totpSkew = 1
	// TOTPIssuer は、認証アプリに表示する発行者の名前。
	TOTPIssuer = "vulnora"

	// RecoveryCodeCount は、復旧コードの数。
	RecoveryCodeCount = 10
	// recoveryCodeLen は、復旧コードの文字数（区切りを除く）。base32 の 16 文字で 80 ビット。
	recoveryCodeLen = 16
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret は、新しいキーを作って返す。
func NewTOTPSecret() ([]byte, error) {
	b := make([]byte, totpSecretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EncodeTOTPSecret は、キーを、認証アプリに手で入力する形（base32）にする。
func EncodeTOTPSecret(secret []byte) string {
	return base32NoPad.EncodeToString(secret)
}

// TOTPURI は、認証アプリに読ませる URI（QR コードの中身）を返す。
func TOTPURI(secret []byte, username string) string {
	q := url.Values{}
	q.Set("secret", EncodeTOTPSecret(secret))
	q.Set("issuer", TOTPIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod.Seconds())))
	return "otpauth://totp/" + url.PathEscape(TOTPIssuer+":"+username) + "?" + q.Encode()
}

// totpStep は、時刻 t が何番目の時間の区切りかを返す。
func totpStep(t time.Time) int64 {
	return t.Unix() / int64(totpPeriod.Seconds())
}

// totpCode は、時間の区切り step のコードを返す（RFC 4226 の HOTP を、区切りの番号で計算する）。
func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // G115: step は時刻から作る、負にならない値
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

// TOTPCode は、時刻 t のコードを返す。検証（VerifyTOTP）と同じ計算で、テストから認証アプリの代わりに使う。
func TOTPCode(secret []byte, t time.Time) string {
	return totpCode(secret, totpStep(t))
}

// DecodeTOTPSecret は、EncodeTOTPSecret の文字列をキーに戻す。
func DecodeTOTPSecret(s string) ([]byte, error) {
	return base32NoPad.DecodeString(s)
}

// VerifyTOTP は、code が、時刻 now の前後（1つ分のずれまで）のコードなら、その時間の区切りと true を返す。
// 同じコードを2回使わせないよう、lastStep 以前の区切りのコードは受け付けない。
// 呼び出し側は、返った区切りを保存して、次の検証の lastStep に渡す。
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != totpDigits || len(secret) == 0 {
		return 0, false
	}
	cur := totpStep(now)
	var matched int64
	ok := false
	// 途中で抜けず、すべての候補を比べる（かかる時間から、どの区切りに合ったかが分からないように）。
	for step := cur - totpSkew; step <= cur+totpSkew; step++ {
		if Equal(totpCode(secret, step), code) && step > lastStep && !ok {
			matched, ok = step, true
		}
	}
	return matched, ok
}

// IsTOTPCode は、s が認証アプリのコードの形（6桁の数字）なら true を返す。違えば、復旧コードとして扱う。
func IsTOTPCode(s string) bool {
	if len(s) != totpDigits {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// NewRecoveryCodes は、復旧コードを作る。表示する形（xxxx-xxxx-xxxx-xxxx）で返す。
// 認証アプリを失くしたときに、コードの代わりに1回ずつ使える。
func NewRecoveryCodes() ([]string, error) {
	out := make([]string, 0, RecoveryCodeCount)
	for len(out) < RecoveryCodeCount {
		b := make([]byte, recoveryCodeLen*5/8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		s := strings.ToLower(base32NoPad.EncodeToString(b))
		out = append(out, s[0:4]+"-"+s[4:8]+"-"+s[8:12]+"-"+s[12:16])
	}
	return out, nil
}

// NormalizeRecoveryCode は、入力された復旧コードから区切りと空白を除き、小文字にそろえる。
// 復旧コードの形でなければ空文字を返す。
func NormalizeRecoveryCode(s string) string {
	s = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
	if len(s) != recoveryCodeLen {
		return ""
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return ""
		}
	}
	return s
}

// HashRecoveryCode は、復旧コードの SHA-256 を返す。DB にはこれだけを置く。
// 復旧コードは 80 ビットのランダムな値なので、パスワードのような遅いハッシュは要らない。
func HashRecoveryCode(code string) string {
	return hashCode("recovery:" + NormalizeRecoveryCode(code))
}

// --- キーの暗号化 ---
//
// TOTP のキーは、検証のたびに元の値が要るので、ハッシュにはできない。
// データ保存先の鍵ファイル（本人だけが読める）で暗号化してから DB に置く。
// DB のファイルやバックアップだけが漏れても、キーが分からないようにするため。

const secretKeyLen = 32

// TOTPContext は、TOTP のキーを暗号化するときの context（Seal と Open に渡す）。
func TOTPContext(userID int64) string {
	return "totp:" + strconv.FormatInt(userID, 10)
}

// ParseSecretKey は、鍵（32 バイトを16進数で書いたもの）を読む。前後の空白は無視する。
// 値はエラーに含めない。
func ParseSecretKey(s string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(key) != secretKeyLen {
		return nil, errors.New("鍵の形式が不正です（32 バイトを16進数の 64 文字で書いてください。例: openssl rand -hex 32）")
	}
	return key, nil
}

// ReadSecretKeyFile は、鍵ファイルを読む。②セルフホストで、サーバーを動かす人が用意したファイルを読むときに使う（Issue #88）。
func ReadSecretKeyFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: path はサーバーを動かす人が設定で決める鍵ファイル
	if err != nil {
		return nil, fmt.Errorf("鍵ファイルを読めません: %w", err)
	}
	key, err := ParseSecretKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// LoadOrCreateSecretKey は、鍵ファイルを読み、無ければ作る。
func LoadOrCreateSecretKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: path はワークスペースが決める鍵ファイルで、利用者の入力ではない
	if err == nil {
		key, err := ParseSecretKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("鍵ファイルの形式が不正です: %s", path)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, secretKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: 同上
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}

// Seal は、plaintext を key で暗号化（AES-256-GCM）して、文字列にして返す。
// context は、何のための値かを表す文字列（"totp:利用者の番号" など）。別の用途や別の利用者の値に差し替えられても、
// 復号に失敗するようにする。
func Seal(key, plaintext []byte, context string) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "v1:" + base64.RawStdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, []byte(context))), nil
}

// Open は、Seal の文字列を復号する。鍵か context が違う、または値が書き換えられていれば、エラーを返す。
func Open(key []byte, sealed, context string) ([]byte, error) {
	body, ok := strings.CutPrefix(sealed, "v1:")
	if !ok {
		return nil, errors.New("暗号化した値の形式が不正です")
	}
	raw, err := base64.RawStdEncoding.DecodeString(body)
	if err != nil {
		return nil, errors.New("暗号化した値の形式が不正です")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("暗号化した値の形式が不正です")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(context))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != secretKeyLen {
		return nil, errors.New("鍵の長さが不正です")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
