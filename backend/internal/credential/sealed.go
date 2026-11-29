package credential

import (
	"context"
	"errors"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Sealed は、②セルフホストでの資格情報の保存先（Issue #88）。サーバーの設定で渡す鍵で暗号化（AES-256-GCM）して、
// DB の credentials に置く。平文は DB に置かない。暗号化の context に参照キーを入れ、別の参照キーの値に差し替えられても
// 復号に失敗するようにする（要件定義書 v4 15章「秘密情報の置き場所」）。
type Sealed struct {
	DB  *store.Store
	Key []byte
}

// opTimeout は、DB の操作1回の上限。Store のメソッドが context を受け取らないため、ここで決める。
const opTimeout = 10 * time.Second

// Context は、参照キー ref の値を暗号化するときの context。
func Context(ref string) string { return "credential:" + ref }

// Get は ref の値を返す。
func (c Sealed) Get(ref string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	sealed, err := c.DB.GetCredential(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	v, err := auth.Open(c.Key, sealed, Context(ref))
	if err != nil {
		// 鍵が違うか、値が書き換えられている。値はエラーに含めない。
		return "", errors.New("保存した資格情報を復号できません（鍵が違う可能性があります）")
	}
	return string(v), nil
}

// Set は ref に値を保存する。既にあれば置き換える。
func (c Sealed) Set(ref, secret string) error {
	sealed, err := auth.Seal(c.Key, []byte(secret), Context(ref))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	return c.DB.PutCredential(ctx, ref, sealed)
}

// Delete は ref の値を消す。無ければ ErrNotFound。
func (c Sealed) Delete(ref string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	err := c.DB.DeleteCredential(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// ContextOf は、DB にある暗号化した値の context を返す（鍵の確認と入れ替えに使う）。
func ContextOf(v store.SealedValue) string {
	if v.Kind == store.SealedTOTP {
		return auth.TOTPContext(v.UserID)
	}
	return Context(v.Ref)
}

// CheckKey は、DB にある暗号化した値が、すべて key で復号できるかを確かめる。復号できない数を返す。
// ②の起動時に、鍵の取り違えに気づけるようにする（気づかないと、TOTP のログインや外部 AI への送信が、あとで失敗する）。
func CheckKey(ctx context.Context, db *store.Store, key []byte) (bad int, err error) {
	vals, err := db.SealedValues(ctx)
	if err != nil {
		return 0, err
	}
	for _, v := range vals {
		if _, err := auth.Open(key, v.Sealed, ContextOf(v)); err != nil {
			bad++
		}
	}
	return bad, nil
}

// Rewrap は、DB にある暗号化した値を、oldKey で復号して newKey で暗号化し直す（鍵の入れ替え）。
// 1つでも oldKey で復号できなければ、何も変えずにエラーを返す。暗号化し直した数を返す。
func Rewrap(ctx context.Context, db *store.Store, oldKey, newKey []byte) (int, error) {
	return db.RewrapSecrets(ctx, func(v store.SealedValue) (string, error) {
		c := ContextOf(v)
		plain, err := auth.Open(oldKey, v.Sealed, c)
		if err != nil {
			return "", errors.New("いまの鍵で復号できない値があります（古い鍵が違う可能性があります）。何も変えていません")
		}
		return auth.Seal(newKey, plain, c)
	})
}
