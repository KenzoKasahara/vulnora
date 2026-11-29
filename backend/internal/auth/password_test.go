package auth

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	const pw = "tr0ub4dor&3-horse-staple" //nolint:gosec // G101: テスト用に作った、どこでも使っていない値
	h1, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=47104,t=1,p=1$") {
		t.Fatalf("ハッシュの形式が違う: %s", h1)
	}
	if strings.Contains(h1, pw) {
		t.Fatal("ハッシュにパスワードそのものが入っている")
	}
	if h1 == h2 {
		t.Fatal("ソルトが毎回同じ")
	}
	tests := []struct {
		name     string
		hash, pw string
		want     bool
	}{
		{"正しいパスワード", h1, pw, true},
		{"別のソルトのハッシュでも合う", h2, pw, true},
		{"違うパスワード", h1, pw + "x", false},
		{"空のパスワード", h1, "", false},
		{"長すぎるパスワード", h1, strings.Repeat("a", MaxPasswordLen*4+1), false},
		{"壊れたハッシュ", "!", pw, false},
		{"別の方式のハッシュ", strings.Replace(h1, "argon2id", "argon2i", 1), pw, false},
		{"大きすぎるメモリの指定は計算しない", strings.Replace(h1, "m=47104", "m=99999999", 1), pw, false},
		{"空のハッシュ", "", pw, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := VerifyPassword(tt.hash, tt.pw); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	VerifyDummy(pw) // 落ちないこと
}

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		name     string
		pw, user string
		wantOK   bool
	}{
		{"十分に長い", "blue-kettle-91-river", "kenzo", true},
		{"ちょうど12文字", "x7Kp2mQ9vLw4", "kenzo", true},
		{"日本語も数える", "これは長いパスワードです一二三", "kenzo", true},
		{"11文字は短い", "x7Kp2mQ9vLw", "kenzo", false},
		{"長すぎる", strings.Repeat("ab1", 43), "kenzo", false},
		{"よく使われるもの", "Password1234", "kenzo", false},
		{"同じ文字の繰り返し", "aaaaaaaaaaaaaa", "kenzo", false},
		{"短い並びの繰り返し", "abc1abc1abc1abc1", "kenzo", false},
		{"連番", "abcdefghijklmnop", "kenzo", false},
		{"逆の連番", "zyxwvutsrqpon", "kenzo", false},
		{"メールアドレスの @ より前を含む", "Kenzo-2026-secret", "kenzo@example.com", false},
		{"メールアドレスを含む", "x-kenzo@example.com-x", "kenzo@example.com", false},
		{"@ より前が短ければ、それだけでは弾かない", "blue-kettle-91-river", "ke@example.com", true},
		{"制御文字", "blue-kettle-91\x00river", "kenzo", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := ValidatePassword(tt.pw, tt.user)
			if (msg == "") != tt.wantOK {
				t.Fatalf("msg = %q, wantOK = %v", msg, tt.wantOK)
			}
		})
	}
}

// TestValidateUsername は、ログインの ID がメールアドレスの形でなければ受け付けないことを確かめる（Issue #86）。
func TestValidateUsername(t *testing.T) {
	tests := []struct {
		in     string
		want   string // NormalizeUsername の結果
		wantOK bool
	}{
		{"  Kenzo@Example.com ", "kenzo@example.com", true},
		{"a.b_c-d+tag@mail.example.co.jp", "a.b_c-d+tag@mail.example.co.jp", true},
		{"a@b.io", "a@b.io", true},
		{strings.Repeat("a", 64) + "@example.com", strings.Repeat("a", 64) + "@example.com", true},
		{"kenzo", "kenzo", false},
		{"", "", false},
		{"@example.com", "@example.com", false},
		{"kenzo@", "kenzo@", false},
		{"kenzo@localhost", "kenzo@localhost", false},
		{"kenzo@example..com", "kenzo@example..com", false},
		{"kenzo@-example.com", "kenzo@-example.com", false},
		{"kenzo@example.com.", "kenzo@example.com.", false},
		{"ken zo@example.com", "ken zo@example.com", false},
		{"ken@zo@example.com", "ken@zo@example.com", false},
		{".kenzo@example.com", ".kenzo@example.com", false},
		{"ken..zo@example.com", "ken..zo@example.com", false},
		{"けんぞう@example.com", "けんぞう@example.com", false},
		{"kenzo@例え.jp", "kenzo@例え.jp", false},
		{"Kenzo <kenzo@example.com>", "kenzo <kenzo@example.com>", false},
		{strings.Repeat("a", 65) + "@example.com", strings.Repeat("a", 65) + "@example.com", false},
		{"a@" + strings.Repeat("b", 250) + ".com", "a@" + strings.Repeat("b", 250) + ".com", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := NormalizeUsername(tt.in)
			if got != tt.want {
				t.Fatalf("normalize = %q, want %q", got, tt.want)
			}
			if msg := ValidateUsername(got); (msg == "") != tt.wantOK {
				t.Fatalf("msg = %q, wantOK = %v", msg, tt.wantOK)
			}
		})
	}
}

func TestGeneratePassword(t *testing.T) {
	a, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || len(a) != 20 {
		t.Fatalf("a = %q, b = %q", a, b)
	}
	if msg := ValidatePassword(a, "kenzo"); msg != "" {
		t.Fatalf("作った仮のパスワードが決まりを満たさない: %s", msg)
	}
}

func TestToken(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if len(a) != 64 || a == b {
		t.Fatalf("a = %q, b = %q", a, b)
	}
	if h := HashToken(a); h == a || len(h) != 64 || h != HashToken(a) || h == HashToken(b) {
		t.Fatalf("hash = %q", h)
	}
}

// TestThrottle は、5回続けて失敗したら1分待たせ、以後は失敗のたびに倍（最長 15 分）にすることを確かめる。
func TestThrottle(t *testing.T) {
	now := time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)
	th := NewThrottle()
	th.now = func() time.Time { return now }

	for i := 1; i <= 4; i++ {
		th.Fail("kenzo")
		if w := th.Wait("kenzo"); w != 0 {
			t.Fatalf("%d 回目の失敗で待たされた: %v", i, w)
		}
	}
	wants := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, want := range wants {
		th.Fail("kenzo")
		if w := th.Wait("kenzo"); w != want {
			t.Fatalf("%d 回目の失敗: 待ち時間 = %v, want %v", i+5, w, want)
		}
		if w := th.Wait("other"); w != 0 {
			t.Fatalf("別の ID まで待たされた: %v", w)
		}
		now = now.Add(want - time.Second)
		if w := th.Wait("kenzo"); w != time.Second {
			t.Fatalf("待ち時間の終わりの1秒前: %v", w)
		}
		now = now.Add(time.Second)
		if w := th.Wait("kenzo"); w != 0 {
			t.Fatalf("待ち時間が過ぎても待たされた: %v", w)
		}
	}

	// 成功したら、回数を忘れる。
	th.Reset("kenzo")
	th.Fail("kenzo")
	if w := th.Wait("kenzo"); w != 0 {
		t.Fatalf("成功のあとの1回目の失敗で待たされた: %v", w)
	}

	// 最後の失敗から1日たったら、回数を忘れる。
	for range 4 {
		th.Fail("stale")
	}
	now = now.Add(25 * time.Hour)
	th.Fail("stale")
	if w := th.Wait("stale"); w != 0 {
		t.Fatalf("1日たったあとの失敗で待たされた: %v", w)
	}
}

// TestThrottleBounded は、でたらめな ID を大量に送られても、覚えておく数が上限を超えないことを確かめる。
func TestThrottleBounded(t *testing.T) {
	now := time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)
	th := NewThrottle()
	th.now = func() time.Time { return now }
	for i := range throttleMaxKeys + 500 {
		now = now.Add(time.Millisecond)
		th.Fail("user-" + strconv.Itoa(i))
	}
	if n := len(th.entries); n > throttleMaxKeys {
		t.Fatalf("覚えている数 = %d, 上限 = %d", n, throttleMaxKeys)
	}
}
