package diagram

import (
	"regexp"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/secretmask"
)

// maskedWord は、保存する構成図で伏せた箇所に入れる語。
// [MASKED] の角かっこは Mermaid の部品の記法（id[ラベル]）と同じ文字で、図の構文を壊すため、かっこを外す。
const maskedWord = "MASKED"

// keptRunes は、伏せた値の中にあっても残す文字。Mermaid で部品やつながりのラベルを囲む文字と、改行。
// 値と一緒に消すと、閉じかっこが消えたり行がつながったりして、図の構文が壊れる。
const keptRunes = "[]{}()|\n"

var privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`)

// Mask は構成図（Mermaid）の中の認証情報らしい値を伏せる（Issue #179）。
// アップロードした図やリポジトリの図も、保存する前にこれを通し、シークレットの生値を DB に置かない（要件9.2）。
// 規則は図の全体にかけ、一致した値は MASKED と、値の中にあった keptRunes の文字（出てきた順）に置き換える。
// 秘密鍵のブロックは、BEGIN の行から END の行（無ければ末尾）までを、行ごとに伏せる（文書と同じ。Issue #169）。
func Mask(mermaid string) string {
	lines := strings.Split(mermaid, "\n")
	inKey := false
	for i, l := range lines {
		switch {
		case inKey:
			lines[i] = hide(l)
			if strings.Contains(l, "-----END ") {
				inKey = false
			}
		case privateKeyBegin.MatchString(l) && !strings.Contains(l, "-----END "):
			lines[i] = hide(l)
			inKey = true
		}
	}
	return secretmask.Replace(strings.Join(lines, "\n"), hide)
}

// hide は値を MASKED にし、値の中の keptRunes の文字だけを順に残す。
// すでに伏せた箇所にもう一度かけても変わらない（MASKED|] は MASKED|] のまま）。
func hide(secret string) string {
	var b strings.Builder
	b.WriteString(maskedWord)
	for _, c := range secret {
		if strings.ContainsRune(keptRunes, c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}
