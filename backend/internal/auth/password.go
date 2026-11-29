package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// パスワードとログインの ID の決まり（要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
const (
	MinPasswordLen = 12
	// MaxPasswordLen は、長すぎる入力でハッシュの計算に時間を使わされないための上限。
	MaxPasswordLen = 128
	// MaxUsernameLen は、ログインの ID（メールアドレス）の長さの上限（RFC 5321 の上限）。
	MaxUsernameLen = 254
	// maxLocalPartLen は、メールアドレスの @ より前の部分の長さの上限（RFC 5321）。
	maxLocalPartLen = 64
)

// Argon2id のパラメーター（OWASP の推奨の1つ。メモリ 46MiB、反復1回、並列1）。
// 変えるときは、古いハッシュも検証できるよう、ハッシュの文字列に書いた値で検証する（VerifyPassword）。
const (
	argonMemoryKiB = 46 * 1024
	argonTime      = 1
	argonThreads   = 1
	argonKeyLen    = 32
	argonSaltLen   = 16
)

// hashSlots は、同時に計算するハッシュの数を抑える。1回あたり 46MiB を使うので、
// ログインの要求を一度に大量に送られても、メモリを使い切らないようにする。
var hashSlots = make(chan struct{}, 4)

// ログインの ID は、メールアドレスにする（Issue #86。2026-11-13 に利用者と合意）。
// 自由なユーザー名だと、複数の組織が入ったときに admin のような名前がぶつかるため。
// メールの送信は持たないので、そのアドレスが本人のものかは確かめない。
// DB の列と API の項目は username のまま使う。

// NormalizeUsername は、ログインの ID（メールアドレス）の前後の空白を除き、小文字にそろえる。
// @ より前の部分の大文字と小文字は、区別しないものとして扱う（同じ人が、2つのアカウントを持たないように）。
func NormalizeUsername(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// invalidEmail は、メールアドレスの形でないときの、利用者向けの文言。
const invalidEmail = "メールアドレスの形で入力してください（例: taro@example.com）"

// ValidateUsername は、小文字にそろえたログインの ID が、メールアドレスの形かを検証し、問題があれば利用者向けの理由を返す。
// 受け付けるのは、ふつうに使われる形だけ（引用符で囲んだ形、IP アドレスの形、英数字以外のドメインは受け付けない）。
func ValidateUsername(name string) string {
	if len(name) > MaxUsernameLen {
		return fmt.Sprintf("メールアドレスは %d 文字以内にしてください", MaxUsernameLen)
	}
	local, domain, ok := strings.Cut(name, "@")
	if !ok || local == "" || len(local) > maxLocalPartLen || strings.Contains(domain, "@") {
		return invalidEmail
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return invalidEmail
	}
	for _, c := range local {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune(".!#$%&'*+/=?^_`{|}~-", c) {
			return invalidEmail
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return invalidEmail
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return invalidEmail
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return invalidEmail
			}
		}
	}
	return ""
}

// ValidatePassword は新しいパスワードを検証し、問題があれば利用者向けの理由を返す。
// 長さの下限を設け、よく使われるものと、メールアドレス（と、その @ より前の部分）を含むものを拒否する
// （要件定義書 v4 7章「認証」）。username は、小文字にそろえたログインの ID。
func ValidatePassword(password, username string) string {
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLen {
		return fmt.Sprintf("パスワードは %d 文字以上にしてください", MinPasswordLen)
	}
	if n > MaxPasswordLen || !utf8.ValidString(password) {
		return fmt.Sprintf("パスワードは %d 文字以内にしてください", MaxPasswordLen)
	}
	for _, c := range password {
		if unicode.IsControl(c) {
			return "パスワードに制御文字は使えません"
		}
	}
	lower := strings.ToLower(password)
	username = strings.ToLower(username)
	local, _, _ := strings.Cut(username, "@")
	// @ より前が短すぎるとき（a@example.com など）は、それだけでは弾かない（ほとんどのパスワードが通らなくなる）。
	if (username != "" && strings.Contains(lower, username)) || (len(local) >= 3 && strings.Contains(lower, local)) {
		return "パスワードにメールアドレスを含めないでください"
	}
	if commonPasswords[lower] || isMonotonous(lower) {
		return "よく使われるパスワードです。別のものにしてください"
	}
	return ""
}

// isMonotonous は、同じ文字の繰り返し、短い並びの繰り返し、連番（abcdef…、123456…）なら true を返す。
func isMonotonous(s string) bool {
	r := []rune(s)
	// 1〜4 文字の並びの繰り返し（aaaaaaaaaaaa、abababababab、abc1abc1abc1）。
	for unit := 1; unit <= 4; unit++ {
		repeated := true
		for i := unit; i < len(r); i++ {
			if r[i] != r[i-unit] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	// 1つずつ増える、または減る並び。
	up, down := true, true
	for i := 1; i < len(r); i++ {
		if r[i] != r[i-1]+1 {
			up = false
		}
		if r[i] != r[i-1]-1 {
			down = false
		}
	}
	return up || down
}

// HashPassword はパスワードを Argon2id でハッシュ化し、パラメーターとソルトを含む文字列にして返す。
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hashSlots <- struct{}{}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	<-hashSlots
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// dummyHash は、いない利用者のログインでも同じだけ時間をかけるためのハッシュ（VerifyDummy）。最初に使うときに作る。
var dummyHash = sync.OnceValue(func() string {
	h, err := HashPassword("vulnora-dummy-password")
	if err != nil {
		return "" // 乱数が読めない。VerifyPassword は false を返すだけで、ログインは通さない
	}
	return h
})

// VerifyDummy は、結果を使わない検証を1回行う。利用者がいるかどうかで応答の時間が変わらないようにする
// （要件定義書 v4 7章「認証」: ログインの成否でアカウントの有無が分からないようにする）。
func VerifyDummy(password string) {
	_ = VerifyPassword(dummyHash(), password)
}

// VerifyPassword は、パスワードがハッシュと合えば true を返す。
func VerifyPassword(encoded, password string) bool {
	if len(password) > MaxPasswordLen*utf8.UTFMax {
		return false
	}
	p, err := parseHash(encoded)
	if err != nil {
		return false
	}
	hashSlots <- struct{}{}
	key := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key))) //nolint:gosec // G115: 長さは parseHash で確かめてある
	<-hashSlots
	return subtle.ConstantTimeCompare(key, p.key) == 1
}

type hashParams struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

// parseHash は HashPassword の文字列を読む。DB の値が壊れていても、大きすぎるパラメーターでは計算しない。
func parseHash(encoded string) (hashParams, error) {
	var p hashParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, errors.New("ハッシュの形式が不正です")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return p, errors.New("ハッシュの版が不正です")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return p, errors.New("ハッシュのパラメーターが不正です")
	}
	if p.memory < 8 || p.memory > 1<<20 || p.time < 1 || p.time > 16 || p.threads < 1 || p.threads > 16 {
		return p, errors.New("ハッシュのパラメーターが範囲外です")
	}
	var err error
	if p.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil || len(p.salt) < 8 {
		return p, errors.New("ハッシュのソルトが不正です")
	}
	if p.key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(p.key) < 16 || len(p.key) > 64 {
		return p, errors.New("ハッシュの値が不正です")
	}
	return p, nil
}

// GeneratePassword は、パスワードの再設定で渡す仮のパスワードを作る（英数字 20 文字。紛らわしい文字は使わない）。
func GeneratePassword() (string, error) {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const n = 20
	out := make([]byte, 0, n)
	buf := make([]byte, 1)
	// 文字の種類（56）で割り切れない値を捨てて、偏りが出ないようにする。
	limit := byte(256 - 256%len(alphabet))
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if buf[0] < limit {
			out = append(out, alphabet[int(buf[0])%len(alphabet)])
		}
	}
	return string(out), nil
}

// commonPasswords は、よく使われるパスワードのうち、長さの下限（12 文字）を満たすもの。小文字で比べる。
// 12 文字に満たないものは長さで弾かれ、繰り返しと連番は isMonotonous で弾くので、ここには置かない。
var commonPasswords = func() map[string]bool {
	list := []string{
		"password1234", "password12345", "password123456", "passwordpassword", "password@123", "password!234",
		"p@ssw0rd1234", "p@ssword1234", "passw0rd1234", "mypassword123", "newpassword1", "newpassword123",
		"changeme1234", "changemenow1", "changeme12345", "letmein12345", "letmeinplease", "welcome12345",
		"welcome123456", "welcome@1234", "administrator", "administrator1", "admin1234567", "admin12345678",
		"adminadminadmin", "adminpassword", "rootpassword", "rootroot1234", "qwertyuiop12", "qwertyuiop123",
		"qwertyuiopas", "qwertyuiop[]", "qwerty123456", "qwerty1234567", "1q2w3e4r5t6y", "1qaz2wsx3edc",
		"q1w2e3r4t5y6", "zaq12wsx3edc", "asdfghjkl123", "asdfghjkl;'\\", "zxcvbnm12345", "1234qwerasdf",
		"iloveyou1234", "iloveyou12345", "iloveyouforever", "sunshine1234", "princess1234", "football1234",
		"baseball1234", "superman1234", "trustno11234", "monkey123456", "dragon123456", "master123456",
		"michael12345", "jennifer1234", "abc123456789", "a1b2c3d4e5f6", "123456789abc", "1234567890ab",
		"1234567890qwe", "0987654321qw", "112233445566", "123123123123", "121212121212", "102030405060",
		"987654321098", "qazwsxedcrfv", "qazwsxedc123", "passwordless", "secretsecret", "secret123456",
		"default12345", "defaultpassword", "testtesttest", "test12345678", "testpassword", "temp12345678",
		"temporary123", "guestguest12", "vulnora12345", "vulnoravulnora", "vulnorapassword",
		"correcthorsebatterystaple", "thisisapassword", "thisismypassword", "iamthepassword", "nopassword123",
	}
	m := make(map[string]bool, len(list))
	for _, p := range list {
		m[p] = true
	}
	return m
}()
