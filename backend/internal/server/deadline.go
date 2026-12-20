package server

import (
	"net/http"
	"time"
)

// BodyReadTimeout は、要求の本文を読み終えるまでの上限（Issue #362）。
// 本文を少しずつ送り続けて接続とゴルーチンを持ち続ける要求を、ログインの前でも打ち切る。
// ソースのアップロード（最大 2GB）は、ログインとロールの確認を通ったあとに createUpload が上限を外す。
const BodyReadTimeout = 60 * time.Second

func (s *Server) bodyReadTimeout() time.Duration {
	if s.bodyTimeout > 0 {
		return s.bodyTimeout
	}
	return BodyReadTimeout
}

// bodyReadDeadline は、本文のある要求に、本文を読み終えるまでの上限を付ける。
//
// net/http は、本文を読み終えると、接続が切れたかを知るための裏の読み込みを始め、そのときに上限を外す。
// そのため、本文を読み終えたあとの時間のかかる処理（LLM を待つ経路など）は、この上限で止まらない。
// 本文の無い要求（GET など）には付けない。裏の読み込みがハンドラーより前に始まっていて、ここで付けると、
// その読み込みが時間切れになって要求の ctx が取り消されるため。
// 応答の書き込みには上限を付けない（2026-12-19 の利用者の決定。要求の中でローカル LLM を最大5分待つ経路がある）。
func bodyReadDeadline(d time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			// テストの ResponseRecorder などは対応していない（ErrNotSupported）。その場合は上限なしで続ける。
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(d))
		}
		next.ServeHTTP(w, r)
	})
}

// clearBodyReadDeadline は、bodyReadDeadline の上限を外す。
// 本文が大きく時間のかかる経路（ソースのアップロード）だけが、ログインとロールの確認のあとに呼ぶ。
func clearBodyReadDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
}
