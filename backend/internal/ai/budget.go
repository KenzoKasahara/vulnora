package ai

import (
	"errors"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// ローカル LLM の入力の上限（Issue #62）。
//
// Ollama は実行時の文脈の長さ（num_ctx）を超えた入力を、エラーにせず黙って切り捨てる。
// 検証機（Ollama 0.40.16、gemma4:e4b）では、1件の問い合わせの上限が入力と出力の合計で 8,192 トークンのときと、
// 16,384 トークンのときがあった（Ollama がメモリに合わせて、モデルを読み込むたびに決め直す）。上限が小さいほうを前提にする。
// OpenAI 互換 API からは num_ctx を指定も取得もできず、LM Studio など Ollama 以外の接続先もあるため、
// 上限は検証機の値を前提にして、送る前の見積もりと、応答のトークン数の両方で確かめる。
const (
	// contextTokens は1件の問い合わせの、入力と出力の合計の上限として仮定する値。
	contextTokens = 8192
	// maxOutputTokens は1回の出力の上限。実測の出力は 1,100〜1,500 トークンだった。利用者が設定する上限は Issue #7 で追加する。
	maxOutputTokens = 2560
	// contextMargin は見積もりの誤差や、メッセージの区切りに使われるトークンの分の余裕。
	contextMargin = 128
	// maxInputTokens は送る前の見積もりで許す入力の量。
	maxInputTokens = contextTokens - maxOutputTokens - contextMargin
	// truncatedMargin は、応答の入力と出力の合計がこれだけ上限に近ければ、切り捨てが起きたとみなす値。
	truncatedMargin = 16
)

// errInputTooLarge は、コードの範囲と文書を縮めても入力が上限に収まらないことを表す。
var errInputTooLarge = errors.New("AI に渡すデータが、ローカル LLM の入力の上限を超えます（長い行が続くファイルなど）。この検出結果は AI では解析できません")

// errContextExceeded は、応答のトークン数から、入力が切り捨てられた疑いがあることを表す。
var errContextExceeded = errors.New("入力がローカル LLM の文脈の長さを超え、切り捨てられた可能性があります。結果は保存しません")

// 見積もりの重み（1文字あたりのトークン数）。検証機の gemma4:e4b での実測より少し多めにしてある。
// 実測（バイト/トークン）: 日本語の文 3.8、Python 2.9、圧縮した JS 1.8、記号の多い行 1.6、ランダムな英数字 1.4、16進 1.15、数字 1.0。
// 全体を一律に厳しくすると、普通のコードと文書まで上限を超える扱いになるため、文字の種類で分ける。
const (
	weightNonASCII = 0.85 // 日本語など
	weightLetter   = 0.3
	weightDigit    = 1.0 // 数字は1文字で1トークンになる
	weightSymbol   = 0.9
	weightSpace    = 0.1
	// weightRandom は、英字と数字が混ざった長い並び（ハッシュ、Base64 など）。1.15〜1.4 文字で 1 トークンになる。
	weightRandom = 0.9
	// randomRunLen は、英字と数字が混ざった並びを weightRandom で数える長さ。
	randomRunLen = 16
)

// estimateTokens は文字列のトークン数を、多めに見積もる。
func estimateTokens(s string) int {
	total := 0.0
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c >= utf8.RuneSelf:
			_, size := utf8.DecodeRuneInString(s[i:])
			total += weightNonASCII
			i += size
		case isAlnumByte(c):
			j, letters, digits := i, 0, 0
			for j < len(s) && isAlnumByte(s[j]) {
				if s[j] >= '0' && s[j] <= '9' {
					digits++
				} else {
					letters++
				}
				j++
			}
			if j-i >= randomRunLen && letters > 0 && digits > 0 {
				total += float64(j-i) * weightRandom
			} else {
				total += float64(letters)*weightLetter + float64(digits)*weightDigit
			}
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			total += weightSpace
			i++
		default:
			total += weightSymbol
			i++
		}
	}
	return int(total) + 1
}

func isAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// inputPlan は、上限に収めるために試す入力の組み合わせ。前から順に試し、最初に収まったものを使う。
// コードは解析の主な材料なので、文書より先には削らない。前後の行数を半分にしても収まらなければ、文書を外す。
var inputPlan = []struct {
	codeLines int // 検出行の前後に付ける行数
	withDocs  bool
}{
	{contextLines, true},
	{contextLines / 2, true},
	{contextLines, false},
	{contextLines / 2, false},
	{5, false},
	{0, false},
}

// fittedInput は上限に収めた入力。
type fittedInput struct {
	User     string
	Snippet  *Snippet
	DocRefs  []store.DocumentRef
	Shrunk   bool // 最初の組み合わせから縮めたら true
	Estimate int  // システム指示と合わせた見積もりのトークン数
}

// fitInput は、システム指示と合わせて maxInputTokens に収まる入力を組み立てる。
// snip は前後 contextLines 行のコード片（無ければ nil）、docs は選んだ文書の箇所。
func fitInput(system string, f store.Finding, snip *Snippet, docs []docInput, refs []store.DocumentRef) (fittedInput, error) {
	for i, p := range inputPlan {
		s := trimSnippet(snip, f, p.codeLines)
		var d []docInput
		var r []store.DocumentRef
		if p.withDocs {
			d, r = docs, refs
		}
		user, err := buildUserMessage(f, s, d)
		if err != nil {
			return fittedInput{}, err
		}
		est := estimateTokens(system) + estimateTokens(user)
		if est <= maxInputTokens {
			return fittedInput{User: user, Snippet: s, DocRefs: r, Shrunk: i > 0, Estimate: est}, nil
		}
	}
	return fittedInput{}, errInputTooLarge
}

// trimSnippet は、コード片を検出行の前後 n 行までに縮める。もとの範囲より広げない。
func trimSnippet(snip *Snippet, f store.Finding, n int) *Snippet {
	if snip == nil || f.StartLine == nil {
		return snip
	}
	start := *f.StartLine
	end := start
	if f.EndLine != nil && *f.EndLine > start {
		end = *f.EndLine
	}
	from := max(snip.StartLine, start-n)
	to := min(snip.EndLine(), end+n)
	if from > to {
		return snip
	}
	lines := snip.Lines[from-snip.StartLine : to-snip.StartLine+1]
	return &Snippet{FilePath: snip.FilePath, StartLine: from, Lines: lines}
}

// contextExceeded は、応答のトークン数が上限に届いていて、入力が切り捨てられた疑いがあるかを返す。
// 見積もりで上限の手前に収めて送っているので、ここに届くのは見積もりが外れたときか、接続先の上限がもっと小さいとき。
func contextExceeded(res Response) bool {
	return res.InputTokens+res.OutputTokens >= contextTokens-truncatedMargin
}
