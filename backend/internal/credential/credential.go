// Package credential は認証情報（外部 AI の API キーなど）を OS の資格情報ストアに置く（Issue #73、#101）。
//
// Windows は資格情報マネージャー、macOS は Keychain、Linux は Secret Service を使う。DB には参照キーだけを置き、
// 値は置かない（要件定義書 v3「秘密情報の管理」）。資格情報ストアが使えない環境では保存せず、利用者が実行ごとに入力する。
// Keyring は他の internal パッケージに依存しない。②の Sealed（sealed.go）は、暗号化に auth を、保存に store を使う。
package credential

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// service は資格情報ストアでの名前。
const service = "vulnora"

// ErrNotFound は参照キーに値が無いことを表す。
var ErrNotFound = errors.New("資格情報が見つかりません")

// ErrUnavailable は資格情報ストアが使えないことを表す。
var ErrUnavailable = errors.New("OS の資格情報ストアを使えません")

// Store は資格情報の保存先。テストでは偽物に差し替える。
type Store interface {
	Get(ref string) (string, error)
	Set(ref, secret string) error
	Delete(ref string) error
}

// 保存先の種類（Issue #445）。画面で、どこに保存するかを示すために返す。
const (
	KindKeyring = "keyring"
	KindSealed  = "sealed"
	KindNone    = "none"
)

// KindOf は保存先 s の種類を返す。nil なら KindNone。
func KindOf(s Store) string {
	switch s.(type) {
	case nil:
		return KindNone
	case Sealed:
		return KindSealed
	case Keyring:
		return KindKeyring
	default:
		return KindNone
	}
}

// Keyring は OS の資格情報ストア。
type Keyring struct{}

// Get は ref の値を返す。
func (Keyring) Get(ref string) (string, error) {
	v, err := keyring.Get(service, ref)
	return v, wrap(err)
}

// Set は ref に値を保存する。既にあれば置き換える。
func (Keyring) Set(ref, secret string) error {
	return wrap(keyring.Set(service, ref, secret))
}

// Delete は ref の値を消す。無ければ ErrNotFound。
func (Keyring) Delete(ref string) error {
	return wrap(keyring.Delete(service, ref))
}

// wrap は資格情報ストアのエラーを、値を含まない2種類のエラーにまとめる。
func wrap(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, keyring.ErrNotFound):
		return ErrNotFound
	default:
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
}
