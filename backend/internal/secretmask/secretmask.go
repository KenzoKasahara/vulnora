// Package secretmask は、文字列の中の認証情報らしい値を伏せる。
// ほかの internal パッケージに依存せず、ai（AI への入力）と diagram（構成図のラベル）から呼ぶ（Issue #165）。
// 切り詰めで値の途中が切れると形式に一致しなくなるため、切り詰める前に Text をかける。
package secretmask

import (
	"regexp"
	"strings"
)

// Masked はマスクした箇所に入れる文字列。
const Masked = "[MASKED]"

// secretPatterns はよく使われる認証情報の形式。ローカル LLM でも、シークレットの生値を AI 入力に含めない（要件定義書 v3「ログのマスキング」）。
// Gitleaks の検出行は ai パッケージが行ごと伏せる。ここではそれ以外の行に残った値を伏せる。
//
// 伏せるのは、ここに挙げた決まった形式と、キー名への代入（assignPattern）だけ。それ以外の形の値は伏せられない。
// エントロピー（文字のランダムさ）では判定しない（ハッシュ値や ID を誤って伏せやすいため）。形式を増やし、
// 伏せられない形があることを、送る前の画面と送信レベルの説明で示す（2026-11-22 に利用者と合意。#157）。
var secretPatterns = []*regexp.Regexp{
	// 秘密鍵のブロック。BEGIN から END まで（1行に収まらない場合は、ai パッケージの maskCode が BEGIN の行以降を伏せる）。
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`),
	regexp.MustCompile(`\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
	regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), // 長さが決まっているので末尾の \b は付けない（最後が - の値を取りこぼすため。#157）
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	// URL に埋め込んだ認証情報（https://user:pass@host）。
	regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`),
	// ここから #157 で足した形式。
	// HTTP の Authorization ヘッダーの値。代入の規則ではキー名のあとの1語（Bearer）しか伏せないため。
	// Bearer は 20 文字以上の値（b64token。改行はまたがない）、Basic はキー名の直後のもの。Token や Digest などのスキームは対象外。
	regexp.MustCompile(`(?i)\bbearer[ \t]+[A-Za-z0-9_.~+/-]{20,}=*`),
	regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?basic\s+[A-Za-z0-9+/]{8,}={0,2}`),
	regexp.MustCompile(`\bgl(?:ptt|dt|rt|soat|cbt)-[A-Za-z0-9_-]{20,}\b`),                  // GitLab のそのほかのトークン
	regexp.MustCompile(`https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]+`), // Slack の Webhook
	regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`),                         // Stripe
	regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),                                          // npm
	regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`),                         // PyPI
	regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`),                                          // Hugging Face
	regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`),                       // SendGrid
	regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,}`),                                       // Google の OAuth のアクセストークン
	regexp.MustCompile(`\bdo[por]_v1_[a-f0-9]{64}\b`),                                      // DigitalOcean
	regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`),                           // Shopify
	regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),                                            // Twilio の API キー
}

// assignPattern は password = "..." のような代入の値。キー名は残し、値だけを伏せる。
// account_key は Azure Storage の接続文字列の AccountKey（#157）。
var assignPattern = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|account[_-]?key|private[_-]?key|client[_-]?secret|auth|credential)[a-z0-9_-]*["']?\s*[:=]\s*)(["']?)([^\s"',;]{4,})`)

// Text は文字列の中の認証情報らしい値を伏せる。伏せた箇所は Masked になる。
func Text(s string) string {
	return Replace(s, func(string) string { return Masked })
}

// Replace は文字列の中の認証情報らしい値を、hide が返す文字列に置き換える（Issue #179）。
// hide には伏せる値だけを渡す（URL のスキームと @、代入のキー名と引用符は残す）。
// 構成図のように、伏せたあとも構文の文字を残したい呼び出し側が使う。
func Replace(s string, hide func(secret string) string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			// URL の場合はスキームを残す。
			if i := strings.Index(m, "://"); i >= 0 && strings.HasSuffix(m, "@") {
				return m[:i+3] + hide(m[i+3:len(m)-1]) + "@"
			}
			return hide(m)
		})
	}
	return assignPattern.ReplaceAllStringFunc(s, func(m string) string {
		g := assignPattern.FindStringSubmatch(m)
		return g[1] + g[2] + hide(g[3])
	})
}
