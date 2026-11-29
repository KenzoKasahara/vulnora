package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSetupCodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-code")
	l := NewSetupCodes(path, time.Minute)
	if l.Redeem("anything") {
		t.Fatal("発行前に受け付けた")
	}
	code, err := l.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if l.Redeem("") || l.Redeem("wrong") {
		t.Fatal("誤ったコードを受け付けた")
	}
	if !l.Redeem(code) {
		t.Fatal("正しいコードを受け付けない")
	}
	if l.Redeem(code) {
		t.Fatal("2回目を受け付けた")
	}
}

func TestSetupCodesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-code")

	// 別のプロセス（setup-url）が発行したコードを、サーバー側で受け付ける
	code, err := NewSetupCodes(path, time.Minute).Issue()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: テストの一時ディレクトリ内のパス
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), code) {
		t.Fatal("コードそのものをファイルに書いている")
	}
	server := NewSetupCodes(path, time.Minute)
	if !server.Redeem(code) {
		t.Fatal("別のインスタンスが発行したコードを受け付けない")
	}

	// 新しく発行すると前のコードは無効になる
	l := NewSetupCodes(path, time.Minute)
	old, _ := l.Issue()
	newer, _ := l.Issue()
	if l.Redeem(old) {
		t.Fatal("古いコードを受け付けた")
	}
	if !l.Redeem(newer) {
		t.Fatal("新しいコードを受け付けない")
	}

	// 期限切れ
	expired := NewSetupCodes(path, time.Minute)
	c, _ := expired.Issue()
	expired.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if expired.Redeem(c) {
		t.Fatal("期限切れのコードを受け付けた")
	}
}
