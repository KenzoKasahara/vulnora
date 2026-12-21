package credential

import (
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestKeyring(t *testing.T) {
	keyring.MockInit() // OS の資格情報ストアの代わりにメモリを使う
	var k Keyring
	if _, err := k.Get("git-token:github.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無い: %v", err)
	}
	if err := k.Set("git-token:github.com", "ghp_T3stOnlyR4nd0m"); err != nil {
		t.Fatal(err)
	}
	if v, err := k.Get("git-token:github.com"); err != nil || v != "ghp_T3stOnlyR4nd0m" {
		t.Fatalf("Get = %q, %v", v, err)
	}
	if err := k.Delete("git-token:github.com"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete("git-token:github.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("2回目: %v", err)
	}

	keyring.MockInitWithError(errors.New("no secret service"))
	if err := k.Set("x", "y"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("使えない: %v", err)
	}
}

func TestKindOf(t *testing.T) {
	tests := []struct {
		name string
		s    Store
		want string
	}{
		{"nil", nil, KindNone},
		{"OS の資格情報ストア", Keyring{}, KindKeyring},
		{"暗号化して DB", Sealed{}, KindSealed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KindOf(tt.s); got != tt.want {
				t.Fatalf("KindOf() = %q, want %q", got, tt.want)
			}
		})
	}
}
