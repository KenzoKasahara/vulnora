package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTOTPVectors は、RFC 6238 付録 B のテストベクトル（SHA-1）で、コードの計算を確かめる。
// RFC の値は8桁なので、下6桁を比べる。
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	tests := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tt := range tests {
		if got := totpCode(secret, totpStep(time.Unix(tt.unix, 0))); got != tt.want {
			t.Errorf("T = %d: got %s, want %s", tt.unix, got, tt.want)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	cur := totpStep(now)
	code := func(offset int64) string { return totpCode(secret, cur+offset) }
	tests := []struct {
		name     string
		code     string
		lastStep int64
		wantStep int64
		wantOK   bool
	}{
		{"いまのコード", code(0), 0, cur, true},
		{"1つ前のコード（入力に時間がかかった）", code(-1), 0, cur - 1, true},
		{"1つ先のコード（端末の時計が進んでいる）", code(1), 0, cur + 1, true},
		{"2つ前のコードは受け付けない", code(-2), 0, 0, false},
		{"2つ先のコードは受け付けない", code(2), 0, 0, false},
		{"同じコードの使い回しは受け付けない", code(0), cur, 0, false},
		{"使ったコードより前のコードも受け付けない", code(-1), cur, 0, false},
		{"使ったコードより先のコードは受け付ける", code(1), cur, cur + 1, true},
		{"違うコード", "000000", 0, 0, false},
		{"桁が足りない", code(0)[:5], 0, 0, false},
		{"空", "", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			step, ok := VerifyTOTP(secret, tt.code, now, tt.lastStep)
			if ok != tt.wantOK || step != tt.wantStep {
				t.Fatalf("step = %d, ok = %v; want %d, %v", step, ok, tt.wantStep, tt.wantOK)
			}
		})
	}
	if _, ok := VerifyTOTP(nil, code(0), now, 0); ok {
		t.Fatal("空のキーで通った")
	}
	if _, ok := VerifyTOTP([]byte("another-secret-12345"), code(0), now, 0); ok {
		t.Fatal("別のキーのコードで通った")
	}
}

func TestTOTPSecretAndURI(t *testing.T) {
	a, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewTOTPSecret()
	if len(a) != 20 || string(a) == string(b) {
		t.Fatalf("キーが不正: %x, %x", a, b)
	}
	enc := EncodeTOTPSecret(a)
	if len(enc) != 32 || strings.ContainsAny(enc, "=01 ") {
		t.Fatalf("base32 の形が違う: %q", enc)
	}
	uri := TOTPURI(a, "kenzo@example.com")
	for _, want := range []string{"otpauth://totp/vulnora:kenzo@example.com?", "secret=" + enc, "issuer=vulnora", "algorithm=SHA1", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Errorf("URI に %q が無い: %s", want, uri)
		}
	}
	for _, tt := range []struct {
		in   string
		want bool
	}{{"123456", true}, {"12345", false}, {"1234567", false}, {"12345a", false}, {"", false}} {
		if got := IsTOTPCode(tt.in); got != tt.want {
			t.Errorf("IsTOTPCode(%q) = %v", tt.in, got)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("数 = %d", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 || seen[c] {
			t.Fatalf("復旧コードの形が違う、または重複: %q", c)
		}
		seen[c] = true
		if IsTOTPCode(c) {
			t.Fatalf("復旧コードが、認証アプリのコードと見分けられない: %q", c)
		}
		// 区切り、空白、大文字と小文字の違いは、同じコードとして扱う。
		variants := []string{c, strings.ToUpper(c), strings.ReplaceAll(c, "-", ""), " " + strings.ReplaceAll(c, "-", " ") + " "}
		for _, v := range variants {
			if HashRecoveryCode(v) != HashRecoveryCode(c) {
				t.Fatalf("%q と %q のハッシュが違う", v, c)
			}
		}
		if h := HashRecoveryCode(c); strings.Contains(h, strings.ReplaceAll(c, "-", "")) || len(h) != 64 {
			t.Fatalf("ハッシュが不正: %q", h)
		}
	}
	for _, bad := range []string{"", "abcd", "abcd-efgh-ijkl-mno1", "abcd-efgh-ijkl-mnop-qrst", "123456"} {
		if NormalizeRecoveryCode(bad) != "" {
			t.Errorf("復旧コードでない値を受け付けた: %q", bad)
		}
	}
}

func TestSeal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-key")
	key, err := LoadOrCreateSecretKey(path)
	if err != nil || len(key) != 32 {
		t.Fatalf("key = %x, err = %v", key, err)
	}
	again, err := LoadOrCreateSecretKey(path)
	if err != nil || string(again) != string(key) {
		t.Fatalf("2回目に別の鍵になった: %v", err)
	}
	secret := []byte("12345678901234567890")
	a, err := Seal(key, secret, "totp:1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Seal(key, secret, "totp:1")
	if a == b || strings.Contains(a, string(secret)) || strings.Contains(a, EncodeTOTPSecret(secret)) {
		t.Fatalf("暗号化した値が不正: %q, %q", a, b)
	}
	if got, err := Open(key, a, "totp:1"); err != nil || string(got) != string(secret) {
		t.Fatalf("復号できない: %q, %v", got, err)
	}
	other := make([]byte, 32)
	tampered := a[:len(a)-2] + "AA"
	tests := []struct {
		name            string
		key             []byte
		sealed, context string
	}{
		{"別の鍵", other, a, "totp:1"},
		{"別の利用者の値として使う", key, a, "totp:2"},
		{"書き換えた値", key, tampered, "totp:1"},
		{"形式が違う", key, "plain", "totp:1"},
		{"短すぎる", key, "v1:AAAA", "totp:1"},
		{"鍵の長さが違う", key[:16], a, "totp:1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Open(tt.key, tt.sealed, tt.context); err == nil {
				t.Fatal("復号できてしまった")
			}
		})
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSecretKey(path); err == nil {
		t.Fatal("不正な鍵ファイルでエラーにならない")
	}
}

func TestParseSecretKey(t *testing.T) {
	valid := strings.Repeat("ab", 32)
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"64 文字の16進数", valid, true},
		{"前後の空白と改行は無視", "  " + valid + "\n", true},
		{"大文字", strings.ToUpper(valid), true},
		{"短い", valid[:62], false},
		{"長い", valid + "ab", false},
		{"16進数でない", strings.Repeat("zz", 32), false},
		{"空", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := ParseSecretKey(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v", err)
			}
			if tt.ok && len(key) != 32 {
				t.Fatalf("len = %d", len(key))
			}
			if err != nil && strings.Contains(err.Error(), tt.in) && tt.in != "" {
				t.Fatal("エラーに入力の値が入っている")
			}
		})
	}
}

func TestTOTPContext(t *testing.T) {
	if TOTPContext(12) != "totp:12" {
		t.Fatalf("TOTPContext(12) = %q（既存の DB の値を復号できなくなる）", TOTPContext(12))
	}
}
