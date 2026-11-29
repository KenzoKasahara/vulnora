package ai

import (
	"context"
	"errors"
	"regexp"
)

// 外部 AI の接続先の設定と API キー（Issue #101）。
//
// プロバイダとモデルは DB の settings に置く。API キーは、①は OS の資格情報ストア、②はサーバーの鍵で暗号化して DB に置き
// （どちらも credential パッケージ。保存と削除は server が行う）、DB の settings には置かない。
// 資格情報ストアが使えない環境では保存せず、送るときに入力してもらい、送るまでメモリにだけ置く。

const (
	settingExternalProvider = "ai.external.provider"
	settingExternalModel    = "ai.external.model"
	apiKeyRefPrefix         = "ai-api-key:"
)

var (
	ErrAPIKeyMissing = errors.New("外部 AI の API キーがありません。管理者が設定で保存するか、送るときに入力してください")
	ErrAPIKeyInvalid = errors.New("API キーの形式が正しくありません")
)

// SecretGetter は API キーの保存先から値を読む（credential.Store を渡す）。
type SecretGetter interface {
	Get(ref string) (string, error)
}

// APIKeyRef は、プロバイダ provider の API キーの、資格情報ストアでの参照キーを返す。
func APIKeyRef(provider string) string { return apiKeyRefPrefix + provider }

// modelPattern はモデル名として受け付ける形（例: claude-opus-5-5、gpt-5.1、org/model:tag）。
var modelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)

// ValidateExternalConfig は、プロバイダとモデル名を確かめる。問題があれば利用者向けの理由を返す。
func ValidateExternalConfig(provider, model string) string {
	if !IsExternalProvider(provider) {
		return "プロバイダは openai か anthropic にしてください"
	}
	if !modelPattern.MatchString(model) {
		return "モデル名は英数字と . _ : / - で、100 文字までにしてください"
	}
	return ""
}

// IsExternalProvider は、name が選べる外部のプロバイダなら true を返す。
func IsExternalProvider(name string) bool {
	for _, p := range ExternalProviders {
		if p == name {
			return true
		}
	}
	return false
}

// ValidateAPIKey は API キーの形を確かめる（印字できる ASCII で、空白を含まない 20〜512 文字）。値は返さない。
func ValidateAPIKey(key string) string {
	if len(key) < 20 || len(key) > 512 {
		return ErrAPIKeyInvalid.Error()
	}
	for i := 0; i < len(key); i++ {
		if key[i] <= ' ' || key[i] > '~' {
			return ErrAPIKeyInvalid.Error()
		}
	}
	return ""
}

// SetExternalConfig はプロバイダとモデル名を保存する。
func (a *Analyzer) SetExternalConfig(ctx context.Context, provider, model string) error {
	if msg := ValidateExternalConfig(provider, model); msg != "" {
		return errors.New(msg)
	}
	return a.Store.SetSettings(ctx, map[string]string{settingExternalProvider: provider, settingExternalModel: model})
}

// externalConfig は、設定したプロバイダとモデル名を返す。未設定か不正なら ErrExternalNotConfigured。
func (a *Analyzer) externalConfig(ctx context.Context) (provider, model string, err error) {
	provider, _, err = a.Store.GetSetting(ctx, settingExternalProvider)
	if err != nil {
		return "", "", err
	}
	model, _, err = a.Store.GetSetting(ctx, settingExternalModel)
	if err != nil {
		return "", "", err
	}
	if ValidateExternalConfig(provider, model) != "" {
		return "", "", ErrExternalNotConfigured
	}
	return provider, model, nil
}

// savedAPIKey は、保存した API キーを返す。無いか読めなければ空文字（理由はログに残す。値は残さない）。
func (a *Analyzer) savedAPIKey(provider string) string {
	if a.Secrets == nil {
		return ""
	}
	v, err := a.Secrets.Get(APIKeyRef(provider))
	if err != nil {
		a.Log.Debug("api key not available", "provider", provider, "err", err)
		return ""
	}
	return v
}

// putOneTimeKey は、送るときに入力した API キーを、送るまでメモリに置く。
func (a *Analyzer) putOneTimeKey(transmissionID int64, key string) {
	a.keysMu.Lock()
	defer a.keysMu.Unlock()
	if a.oneTimeKeys == nil {
		a.oneTimeKeys = map[int64]string{}
	}
	a.oneTimeKeys[transmissionID] = key
}

// takeOneTimeKey は、入力した API キーを取り出して消す。無ければ空文字。
func (a *Analyzer) takeOneTimeKey(transmissionID int64) string {
	a.keysMu.Lock()
	defer a.keysMu.Unlock()
	k := a.oneTimeKeys[transmissionID]
	delete(a.oneTimeKeys, transmissionID)
	return k
}

// newExternal は、プロバイダ name を API キー key で作る。
func (a *Analyzer) newExternal(name, key string) Provider {
	if a.NewExternal != nil {
		return a.NewExternal(name, key)
	}
	a.clientOnce.Do(func() { a.externalClient = NewExternalClient() })
	return newExternalProvider(name, key, a.externalClient)
}
