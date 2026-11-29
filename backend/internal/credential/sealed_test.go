package credential

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
)

// テスト用にランダムに作った、無効なトークン（実在のサービスでは使えない）。
const testSecret = "ghp_T3stOnlyR4nd0mV4lue000000000000000" //nolint:gosec // G101: テスト用のランダムな無効値

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := storetest.Open(t, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestSealed(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	key := newKey(t)
	c := Sealed{DB: st, Key: key}
	const ref = "git-token:github.com"

	if _, err := c.Get(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無い: %v", err)
	}
	if err := c.Set(ref, testSecret); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Get(ref); err != nil || v != testSecret {
		t.Fatalf("Get = %q, %v", v, err)
	}
	// DB には平文を置かない。
	raw, err := st.GetCredential(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, testSecret) || !strings.HasPrefix(raw, "v1:") {
		t.Fatalf("DB の値が暗号化されていない: %q", raw)
	}
	// 置き換え。
	if err := c.Set(ref, testSecret+"2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Get(ref); v != testSecret+"2" {
		t.Fatalf("置き換えたあと: %q", v)
	}
	// 別の鍵では読めない。エラーに値を含めない。
	if _, err := (Sealed{DB: st, Key: newKey(t)}).Get(ref); err == nil || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("別の鍵: %v", err)
	}
	// 別の参照キーの値に差し替えても読めない。
	if err := st.PutCredential(ctx, "git-token:gitlab.com", raw); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("git-token:gitlab.com"); err == nil {
		t.Fatal("別の参照キーに写した値が読めた")
	}
	if err := c.Delete(ref); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("2回目の Delete: %v", err)
	}
}

// addTOTPUser は、TOTP のキーを key で暗号化して置いた利用者を作る。
func addTOTPUser(t *testing.T, st *store.Store, email string, key []byte) store.User {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.DefaultOrganizationID, email, "!", store.RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := auth.Seal(key, []byte("totp-secret-"+email), auth.TOTPContext(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPPending(ctx, u.ID, sealed); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheckKeyAndRewrap(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	oldKey, newKey2 := newKey(t), newKey(t)
	if err := (Sealed{DB: st, Key: oldKey}).Set("git-token:github.com", testSecret); err != nil {
		t.Fatal(err)
	}
	u := addTOTPUser(t, st, "a@example.com", oldKey)

	if bad, err := CheckKey(ctx, st, oldKey); err != nil || bad != 0 {
		t.Fatalf("いまの鍵: bad = %d, %v", bad, err)
	}
	if bad, err := CheckKey(ctx, st, newKey2); err != nil || bad != 2 {
		t.Fatalf("違う鍵: bad = %d, %v", bad, err)
	}

	// 古い鍵が違えば、何も変えない。
	if _, err := Rewrap(ctx, st, newKey(t), newKey2); err == nil {
		t.Fatal("違う古い鍵で入れ替えられた")
	}
	if bad, _ := CheckKey(ctx, st, oldKey); bad != 0 {
		t.Fatalf("失敗した入れ替えで値が変わった: bad = %d", bad)
	}

	n, err := Rewrap(ctx, st, oldKey, newKey2)
	if err != nil || n != 2 {
		t.Fatalf("Rewrap = %d, %v", n, err)
	}
	if bad, _ := CheckKey(ctx, st, newKey2); bad != 0 {
		t.Fatalf("新しい鍵で復号できない: %d", bad)
	}
	if bad, _ := CheckKey(ctx, st, oldKey); bad != 2 {
		t.Fatalf("古い鍵で復号できてしまう: %d", bad)
	}
	if v, err := (Sealed{DB: st, Key: newKey2}).Get("git-token:github.com"); err != nil || v != testSecret {
		t.Fatalf("入れ替えたあとの Git のトークン: %q, %v", v, err)
	}
	got, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := auth.Open(newKey2, got.TOTPSecret, auth.TOTPContext(u.ID))
	if err != nil || string(plain) != "totp-secret-a@example.com" {
		t.Fatalf("入れ替えたあとの TOTP のキー: %q, %v", plain, err)
	}
}

// TestRewrapAtomic は、途中の値が古い鍵で復号できなければ、先に処理した値も含めて何も変えないことを確かめる。
func TestRewrapAtomic(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	oldKey, other, newKey2 := newKey(t), newKey(t), newKey(t)
	if err := (Sealed{DB: st, Key: oldKey}).Set("git-token:a.example", testSecret); err != nil {
		t.Fatal(err)
	}
	// 2件目だけ別の鍵（取り違え）。
	addTOTPUser(t, st, "b@example.com", other)
	if _, err := Rewrap(ctx, st, oldKey, newKey2); err == nil {
		t.Fatal("復号できない値があるのに入れ替えた")
	}
	if v, err := (Sealed{DB: st, Key: oldKey}).Get("git-token:a.example"); err != nil || v != testSecret {
		t.Fatalf("1件目が書き換わった: %q, %v", v, err)
	}
}
