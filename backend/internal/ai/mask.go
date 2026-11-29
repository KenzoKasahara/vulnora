package ai

import (
	"regexp"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/secretmask"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Masked はマスクした箇所に入れる文字列。
const Masked = secretmask.Masked

// MaskedLine は Secrets の検出行の代わりに入れる文字列。
const MaskedLine = "[MASKED: Secrets の検出行]"

var privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`)

// MaskText は文字列の中の認証情報らしい値を伏せる。形式の一覧は secretmask にある（Issue #165）。
func MaskText(s string) string {
	return secretmask.Text(s)
}

// MaskDocument は文書の本文を、DB に保存する前に伏せる（Issue #169）。
// 行ごとに maskCode を通して、閉じていない秘密鍵のブロック（END の行が無いもの）も伏せる。この段では行の数を変えない。
// そのあと全体に MaskText をかけ、改行をまたぐ形（キー名と値が別の行にある代入など）も、これまでどおり伏せる
// （Basic 認証のように、改行をまたいで一致した部分を1つにまとめる形では、行の数が減る。これまでと同じ）。
func MaskDocument(body string) string {
	return MaskText(strings.Join(maskCode(strings.Split(body, "\n"), 1, nil), "\n"))
}

// maskCode は行の配列（lines[0] が firstLine 行目）を伏せる。
// secrets の範囲は行ごと置き換え、閉じていない秘密鍵のブロックは BEGIN の行から末尾（または END の行）までを伏せる。
func maskCode(lines []string, firstLine int, secrets []store.LineRange) []string {
	out := make([]string, len(lines))
	inKey := false
	for i, l := range lines {
		n := firstLine + i
		masked := false
		for _, r := range secrets {
			if n >= r.Start && n <= r.End {
				masked = true
				break
			}
		}
		switch {
		case masked:
			out[i] = MaskedLine
		case inKey:
			out[i] = Masked
			if strings.Contains(l, "-----END ") {
				inKey = false
			}
		case privateKeyBegin.MatchString(l) && !strings.Contains(l, "-----END "):
			out[i] = Masked
			inKey = true
		default:
			out[i] = MaskText(l)
		}
	}
	return out
}
