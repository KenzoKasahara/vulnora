package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Git の URL からの取り込み（Issue #73）は #194 で削除した。前の版が残した設定とトークンの名前。
const (
	legacyGitHostsSetting  = "git.allowedHosts"
	legacyGitTokensSetting = "git.tokens"
	legacyGitTokenPrefix   = "git-token:"
)

// removeLegacyGitTokens は、前の版で保存した Git のトークン（①は OS の資格情報ストア、②は credentials）と、
// settings の git.* を消す（Issue #194）。使われない秘密情報を残さないため。
//
// 資格情報ストアからトークンを1つでも消せなかったときは、settings を残して次の起動でやり直す（参照キーの記録を先に消すと、
// 資格情報ストアに残ったトークンを見つけられなくなる）。そのときは起動を止めず、警告のログだけを出す。
// DB の読み書きに失敗したときは、ほかの起動の処理と同じく起動を止める。
// ②の credentials は一覧を取れるので、settings から参照されていない git-token: の行も消す。
// ログにはホスト名を出さない（顧客を示しうるため）。
func removeLegacyGitTokens(ctx context.Context, st *store.Store, creds credential.Store, log *slog.Logger) error {
	// ①のホストでは credentials を使わないので、行は無い。①のコンテナ（credentialStore=sealed。Issue #445）は、
	// 前の版では資格情報ストアが無くトークンを保存できなかったので、settings の記録だけを消すことになる。
	n, err := st.DeleteLegacyGitCredentials(ctx)
	if err != nil {
		return err
	}
	refs, found, err := legacyGitTokenRefs(ctx, st)
	if err != nil {
		return err
	}
	failed := 0
	for _, ref := range refs {
		if err := creds.Delete(ref); err != nil && !errors.Is(err, credential.ErrNotFound) {
			failed++
		}
	}
	if failed > 0 {
		log.Warn("前の版で保存した Git のトークンを、OS の資格情報ストアから消せませんでした。次の起動でやり直します。"+
			"続くときは、OS の資格情報の管理画面（Windows 資格情報マネージャー、macOS のキーチェーンアクセスなど）で、"+
			"サービス名 vulnora の git-token: で始まる項目を消してください", "count", failed)
		return nil
	}
	if found {
		if err := st.DeleteSettings(ctx, legacyGitHostsSetting, legacyGitTokensSetting); err != nil {
			return err
		}
	}
	if removed := max(int64(len(refs)), n); removed > 0 {
		log.Info("前の版で保存した Git のトークンを消しました", "count", removed)
	}
	return nil
}

// legacyGitTokenRefs は、settings に記録した Git のトークンの参照キーを返す。found は git.* の設定が残っていたか。
// 参照キーは git-token: で始まるものだけを返す（記録が書き換えられていても、ほかの秘密情報を消さない）。
func legacyGitTokenRefs(ctx context.Context, st *store.Store) (refs []string, found bool, err error) {
	_, hasHosts, err := st.GetSetting(ctx, legacyGitHostsSetting)
	if err != nil {
		return nil, false, err
	}
	v, hasTokens, err := st.GetSetting(ctx, legacyGitTokensSetting)
	if err != nil {
		return nil, false, err
	}
	if !hasTokens {
		return nil, hasHosts, nil
	}
	var saved []struct {
		CredentialRef string `json:"credentialRef"`
	}
	// 壊れた記録は読めるところが無いので、settings を消すだけにする。
	if json.Unmarshal([]byte(v), &saved) != nil {
		return nil, true, nil
	}
	for _, t := range saved {
		if strings.HasPrefix(t.CredentialRef, legacyGitTokenPrefix) {
			refs = append(refs, t.CredentialRef)
		}
	}
	return refs, true, nil
}
