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
// 伏せるのは、ここに挙げた決まった形式と、キー名への代入（assignPattern、arrowPattern、elementPattern）と、
// Authorization ヘッダーの値（authPattern）だけ。それ以外の形の値は伏せられない。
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
	// Bearer は 20 文字以上の値（b64token。改行はまたがない）、Basic はキー名の直後のもの。Token や Digest などのスキームは authPattern で伏せる（#355）。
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

// keyNames は、値を伏せる代入のキー名。前後に別の語が付いてもよい（DB_PASSWORD、tokenUrl など）。
// account_key は Azure Storage の接続文字列の AccountKey（#157）。
const keyNames = `(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|account[_-]?key|private[_-]?key|client[_-]?secret|auth|credential)[a-z0-9_-]*`

// passNames は pass と passphrase のキー名（DB_PASS、--pass など。#355）。bypass や compass のような語の途中の pass には
// 当てないよう、前が英字でないものに限る（前の1文字は、残す側に入る）。後ろに続けてよいのは、_ か - で始まる語だけ（passenger には当てない）。
const passNames = `(?:^|[^a-z])pass(?:phrase)?(?:[_-][a-z0-9_-]*)?` //nolint:gosec // G101: キー名を探す正規表現で、パスワードの値ではない

// quotedValue は、引用符で囲んだ4文字以上の値。閉じる引用符までを1つの値とし、空白や区切り文字で切らない（#355）。
// \" のようなエスケープは値の中に含める。閉じる引用符が同じ行に無ければ一致しない。
const quotedValue = `"((?:[^"\\\n]|\\.){4,})"|'((?:[^'\\\n]|\\.){4,})'`

// assignPattern は password = "..." のような代入の値。キー名と引用符は残し、値だけを伏せる。
// 引用符で囲んだ値は閉じる引用符までを、囲んでいない値（または閉じていない値）は空白と , ; ' " の手前までを伏せる。
var assignPattern = regexp.MustCompile(`(?i)((?:` + keyNames + `|` + passNames + `)["']?\s*[:=]\s*)(?:` + quotedValue + `|(["']?)([^\s"',;]{4,}))`)

// arrowPattern は 'password' => '...'（PHP の配列や Ruby のハッシュ）の値（#355）。
// JavaScript のアロー関数（token => token.trim()）を伏せないよう、引用符で囲んだ値に限る。
var arrowPattern = regexp.MustCompile(`(?i)((?:` + keyNames + `|` + passNames + `)["']?\s*=>\s*)(?:` + quotedValue + `)`)

// elementPattern は <password>...</password> のような XML の要素の中身（#355）。要素の名前は代入のキー名と同じ規則で選ぶ。
// 中身は1行に収まるものに限る（構成図で、閉じていない <token> から先の行の部品とつながりをまとめて消さないため）。
// 整形した XML のように、中身の前と後ろに改行が1つずつあるものは伏せる。
var elementPattern = regexp.MustCompile(`(?i)(<(?:[a-z0-9_.:-]*?` + keyNames + `|(?:[a-z0-9_.:-]*[_.:-])?pass(?:phrase)?(?:[_-][a-z0-9_-]*)?)(?:\s[^<>]*)?>[ \t]*\n?[ \t]*)([^<\n]{4,})(\n?[ \t]*</)`)

// authPattern は Authorization ヘッダーの、Bearer と Basic 以外のスキーム（Token、Digest など）の値（#355）。
// 代入の規則ではスキームの語しか伏せないため、スキームの語とそのあとの値を一緒に伏せる。ヘッダーの名前は残す。
var authPattern = regexp.MustCompile(`(?i)(\bauthorization["']?\s*[:=]\s*["']?)([a-z][a-z0-9_-]*[ \t]+[A-Za-z0-9._~+/=-]{8,})`)

// Text は文字列の中の認証情報らしい値を伏せる。伏せた箇所は Masked になる。
func Text(s string) string {
	return Replace(s, func(string) string { return Masked })
}

// Replace は文字列の中の認証情報らしい値を、hide が返す文字列に置き換える（Issue #179）。
// hide には伏せる値だけを渡す（URL のスキームと @、代入のキー名と引用符、要素のタグは残す）。
// 構成図のように、伏せたあとも構文の文字を残したい呼び出し側が使う。
// 伏せた結果にもう一度かけても変わらない（Masked と構成図の MASKED は、どの規則でも同じ文字列に置き換わる）。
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
	s = replaceSubmatch(s, authPattern, func(g []string) string {
		// 構成図の伏せ方では、伏せた値が角かっこの無い MASKED になり、スキームの語に見える。そのまま伏せ直すと、
		// かけるたびに後ろの語を1つずつ消すので、伏せた値には手を付けない（もう一度かけても変わらないように）。
		// 比べるのは hide 自身が返す印で、AI への入力（[MASKED]）ではスキームの語に一致しないので、この除外は効かない。
		if marker := hide(""); marker != "" && strings.HasPrefix(g[2], marker) {
			return g[0]
		}
		return g[1] + hide(g[2])
	})
	s = replaceSubmatch(s, elementPattern, func(g []string) string { return g[1] + hide(g[2]) + g[3] })
	s = replaceSubmatch(s, arrowPattern, func(g []string) string { return g[1] + quoted(g[2], g[3], hide) })
	return replaceSubmatch(s, assignPattern, func(g []string) string {
		if g[2] != "" || g[3] != "" {
			return g[1] + quoted(g[2], g[3], hide)
		}
		return g[1] + g[4] + hide(g[5])
	})
}

// quoted は、quotedValue のどちらかの引用符で一致した値（dq か sq。一致しなかったほうは空）を伏せ、引用符で囲み直す。
func quoted(dq, sq string, hide func(string) string) string {
	if dq != "" {
		return `"` + hide(dq) + `"`
	}
	return `'` + hide(sq) + `'`
}

// replaceSubmatch は、re に一致した箇所を f の結果に置き換える。f にはグループごとの部分文字列を渡す（g[0] が全体。一致しなかったグループは空）。
func replaceSubmatch(s string, re *regexp.Regexp, f func(g []string) string) string {
	var b strings.Builder
	last := 0
	for _, idx := range re.FindAllStringSubmatchIndex(s, -1) {
		g := make([]string, len(idx)/2)
		for i := range g {
			if idx[2*i] >= 0 {
				g[i] = s[idx[2*i]:idx[2*i+1]]
			}
		}
		b.WriteString(s[last:idx[0]])
		b.WriteString(f(g))
		last = idx[1]
	}
	b.WriteString(s[last:])
	return b.String()
}
