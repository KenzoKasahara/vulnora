package ai

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 外部 AI の呼び出しの上限（Issue #7。要件定義書 v4「AI APIの費用上限」）。
//
//   - 1回あたりの最大トークン数: 入力（見積もり）と出力の合計。出力の上限（max_tokens）を、残りの分に絞って送る
//   - 1日の最大リクエスト数: このサーバーの日付（タイムゾーン）で数える。送ったもの（応答が失敗でも）と、確認済みで送信待ちのものを数える
//
// 上限は外部 API にだけかける。費用のかからないローカル LLM にはかけない（2026-10-17 に利用者と合意）。
// 上限に達したら、送らずにエラーを返す（利用者に見せる）。プレビュー、確認、送る直前の3回確かめる。

const (
	settingMaxTokensPerRequest = "ai.external.max_tokens_per_request"
	settingMaxRequestsPerDay   = "ai.external.max_requests_per_day"

	// 既定値（2026-11-11 に利用者が決定。検証段階のうちは厳しめにする）。
	defaultMaxTokensPerRequest = 4000
	defaultMaxRequestsPerDay   = 20

	// 設定できる範囲。トークン数の下限は、出力に minExternalOutputTokens を残せる大きさにする。
	minTokensPerRequest = 2000
	maxTokensPerRequest = 100000
	minRequestsPerDay   = 1
	maxRequestsPerDay   = 1000

	// minExternalOutputTokens は、出力に最低限残すトークン数。実測の出力は 1,100〜1,500 トークンで、
	// これより少ないと JSON の途中で切れて、費用だけかかって結果が残らない。
	minExternalOutputTokens = 1500
)

var (
	ErrRequestLimit = errors.New("きょうの外部 AI の呼び出し回数が上限に達しました。上限は管理者が設定で変えられます")
	ErrTokenLimit   = errors.New("送る内容が、1回あたりの最大トークン数に収まりません。送信レベルを下げるか、管理者が上限を上げてください")
)

// ExternalLimits は外部 AI の呼び出しの上限と、きょうの使用量。
type ExternalLimits struct {
	MaxTokensPerRequest int                 `json:"maxTokensPerRequest"`
	MaxRequestsPerDay   int                 `json:"maxRequestsPerDay"`
	Today               store.ExternalUsage `json:"today"`
}

// ValidateExternalLimits は、上限の値が設定できる範囲かを確かめる。問題があれば利用者向けの理由を返す。
func ValidateExternalLimits(tokens, requests int) string {
	if tokens < minTokensPerRequest || tokens > maxTokensPerRequest {
		return fmt.Sprintf("1回あたりの最大トークン数は %d〜%d にしてください", minTokensPerRequest, maxTokensPerRequest)
	}
	if requests < minRequestsPerDay || requests > maxRequestsPerDay {
		return fmt.Sprintf("1日の最大リクエスト数は %d〜%d にしてください", minRequestsPerDay, maxRequestsPerDay)
	}
	return ""
}

// SetExternalLimits は上限を保存する。値は ValidateExternalLimits で確かめてから渡す。
func (a *Analyzer) SetExternalLimits(ctx context.Context, tokens, requests int) error {
	if msg := ValidateExternalLimits(tokens, requests); msg != "" {
		return errors.New(msg)
	}
	return a.Store.SetSettings(ctx, map[string]string{
		settingMaxTokensPerRequest: strconv.Itoa(tokens),
		settingMaxRequestsPerDay:   strconv.Itoa(requests),
	})
}

// startOfDay は、このサーバーのタイムゾーンでの、きょうの 0 時を返す。
func (a *Analyzer) startOfDay() time.Time {
	now := a.now().In(time.Local)
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.Local)
}

func (a *Analyzer) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// ExternalLimits は上限ときょうの使用量を返す。設定が無いか壊れていれば既定値を使う。
func (a *Analyzer) ExternalLimits(ctx context.Context) (ExternalLimits, error) {
	l := ExternalLimits{MaxTokensPerRequest: defaultMaxTokensPerRequest, MaxRequestsPerDay: defaultMaxRequestsPerDay}
	for _, s := range []struct {
		key      string
		dst      *int
		min, max int
	}{
		{settingMaxTokensPerRequest, &l.MaxTokensPerRequest, minTokensPerRequest, maxTokensPerRequest},
		{settingMaxRequestsPerDay, &l.MaxRequestsPerDay, minRequestsPerDay, maxRequestsPerDay},
	} {
		v, ok, err := a.Store.GetSetting(ctx, s.key)
		if err != nil {
			return l, err
		}
		if n, err := strconv.Atoi(v); ok && err == nil && n >= s.min && n <= s.max {
			*s.dst = n
		}
	}
	u, err := a.Store.ExternalUsageSince(ctx, a.startOfDay())
	if err != nil {
		return l, err
	}
	l.Today = u
	return l, nil
}

// checkLimits は、見積もり estimated トークンの内容を、いま送ってよいかを上限で確かめ、出力の上限（max_tokens）を返す。
// countPending が true なら、確認済みで送信待ちのものも回数に数える（プレビューと確認のとき。送る直前は自分が送信待ちなので数えない）。
func (a *Analyzer) checkLimits(ctx context.Context, estimated int, countPending bool) (int, error) {
	l, err := a.ExternalLimits(ctx)
	if err != nil {
		return 0, err
	}
	used := l.Today.Requests
	if countPending {
		used += l.Today.Pending
	}
	if used >= l.MaxRequestsPerDay {
		return 0, ErrRequestLimit
	}
	out := min(maxOutputTokens, l.MaxTokensPerRequest-estimated)
	if out < minExternalOutputTokens {
		return 0, ErrTokenLimit
	}
	return out, nil
}
