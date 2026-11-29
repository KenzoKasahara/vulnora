package ai

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 見積もりは、検証機の gemma4:e4b で測ったトークン数を下回らない（少なく見積もると切り捨てが起きる）。
// 一方で、日本語やふつうのコードを大きく多く見積もると、文書やコードを無駄に削るので、上限も確かめる。
func TestEstimateTokens(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: 見積もりのテストの入力を作るだけ。毎回同じ文字列にするため、種を固定した擬似乱数を使う
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	var random strings.Builder
	for range 3000 {
		random.WriteByte(alphabet[r.IntN(len(alphabet))])
	}
	tests := []struct {
		name     string
		text     string
		measured int     // 実測のトークン数（2026-11-12、Ollama 0.40.16、gemma4:e4b）
		maxRatio float64 // 見積もり / 実測 の上限。0 なら確かめない
	}{
		{"日本語の文", strings.Repeat("認証はトークンで行い、通信は127.0.0.1に限る。管理画面は情報システム部だけが使う。", 20), 620, 1.5},
		{"圧縮した JS", strings.Repeat("!function(e,t){var n=e.a||{},r=[1,2,3];for(var o=0;o<r.length;o++){n[r[o]]=t(r[o]^0x1f)}}(window,function(x){return x*2+'|'}),", 25), 1725, 0},
		{"記号の多い行", strings.Repeat("{[(<>)]};:!?#$%&*@^~`|\\", 120), 1680, 0},
		// ランダムな英数字は実測で 0.70 トークン/バイト。同じ文字列ではないので、比率で確かめる。
		{"ランダムな英数字", random.String(), 2106, 0},
	}
	for _, tt := range tests {
		got := estimateTokens(tt.text)
		if got < tt.measured {
			t.Errorf("%s: 見積もり %d が実測 %d を下回る", tt.name, got, tt.measured)
		}
		if tt.maxRatio > 0 && float64(got) > float64(tt.measured)*tt.maxRatio {
			t.Errorf("%s: 見積もり %d が実測 %d の %.1f 倍を超える", tt.name, got, tt.measured, tt.maxRatio)
		}
	}
	// 16進（ハッシュ）は実測で 0.873 トークン/文字、数字は 1.0 トークン/文字。
	var hex, digits strings.Builder
	for range 2000 {
		hex.WriteByte("0123456789abcdef"[r.IntN(16)])
		digits.WriteByte("0123456789"[r.IntN(10)])
	}
	if got := estimateTokens(hex.String()); got < 1746 {
		t.Errorf("16進: 見積もり %d が実測 1746 を下回る", got)
	}
	if got := estimateTokens(digits.String()); got < 2000 {
		t.Errorf("数字: 見積もり %d が実測 2000 を下回る", got)
	}
	if estimateTokens("") != 1 {
		t.Error("空文字の見積もり")
	}
}

func TestTrimSnippet(t *testing.T) {
	snip := &Snippet{FilePath: "u1/a.py", StartLine: 10, Lines: strings.Split(strings.TrimSuffix(numbered(70), "\n"), "\n")[9:70]}
	f := store.Finding{FilePath: "u1/a.py", StartLine: intp(40), EndLine: intp(41)}
	tests := []struct {
		n, from, to int
	}{
		{30, 10, 70},
		{15, 25, 56},
		{0, 40, 41},
		{100, 10, 70}, // もとの範囲より広げない
	}
	for _, tt := range tests {
		got := trimSnippet(snip, f, tt.n)
		if got.StartLine != tt.from || got.EndLine() != tt.to || got.Lines[0] != snip.Lines[tt.from-10] {
			t.Errorf("n=%d: %d〜%d", tt.n, got.StartLine, got.EndLine())
		}
	}
	if trimSnippet(nil, f, 5) != nil {
		t.Error("nil はそのまま")
	}
}

func TestFitInput(t *testing.T) {
	codeLines := func(n int, line string) *Snippet {
		s := &Snippet{FilePath: "u1/app.js", StartLine: 1}
		for range n {
			s.Lines = append(s.Lines, line)
		}
		return s
	}
	docs := []docInput{{Name: "spec.md", Heading: "仕様", StartLine: 1, EndLine: 40, Text: strings.Repeat("管理画面は社内からだけ使う。", 214)}} // 約 3,000 字
	refs := []store.DocumentRef{{DocumentID: 1, Name: "spec.md"}}

	// ふつうのコード（前後30行）と 3,000 字の文書は、縮めずに収まる。
	f := store.Finding{Tool: "semgrep", Category: "sast", RuleID: "js-eval", Title: "eval", FilePath: "u1/app.js", StartLine: intp(31), EndLine: intp(31)}
	in, err := fitInput(DefaultPrompt, f, codeLines(61, "    const total = items.reduce((sum, item) => sum + item.price, 0);"), docs, refs)
	if err != nil || in.Shrunk || len(in.DocRefs) != 1 || in.Snippet.StartLine != 1 || len(in.Snippet.Lines) != 61 || in.Estimate > maxInputTokens {
		t.Fatalf("ふつうの入力: shrunk=%v docs=%d lines=%d estimate=%d err=%v", in.Shrunk, len(in.DocRefs), len(in.Snippet.Lines), in.Estimate, err)
	}

	// 長い行が続くファイル（圧縮した JS）は、文書を外し、コードの範囲を縮めて収める。
	minified := strings.Repeat("n[r[o]]=t(r[o]^0x1f);", 24)[:500]
	in, err = fitInput(DefaultPrompt, f, codeLines(61, minified), docs, refs)
	if err != nil || !in.Shrunk || len(in.DocRefs) != 0 || strings.Contains(in.User, "spec.md") || len(in.Snippet.Lines) >= 61 || in.Estimate > maxInputTokens {
		t.Fatalf("長い行: shrunk=%v docs=%d lines=%d estimate=%d err=%v", in.Shrunk, len(in.DocRefs), len(in.Snippet.Lines), in.Estimate, err)
	}
	if !strings.Contains(in.User, minified) {
		t.Fatal("検出行が残っていない")
	}

	// 検出の範囲そのものが上限を超えるときは、解析しない。
	huge := store.Finding{Tool: "semgrep", Category: "sast", RuleID: "x", Title: "x", FilePath: "u1/app.js", StartLine: intp(1), EndLine: intp(200)}
	if _, err := fitInput(DefaultPrompt, huge, codeLines(200, minified), nil, nil); !errors.Is(err, errInputTooLarge) {
		t.Fatalf("大きすぎる入力の err = %v", err)
	}
}

func TestContextExceeded(t *testing.T) {
	tests := []struct {
		in, out int
		want    bool
	}{
		{900, 1500, false},
		{contextTokens - truncatedMargin - 1, 0, false},
		{8195, 0, true}, // 実測で切り捨てが起きたときの値
		{7000, 1180, true},
	}
	for _, tt := range tests {
		if got := contextExceeded(Response{InputTokens: tt.in, OutputTokens: tt.out}); got != tt.want {
			t.Errorf("%d+%d: %v", tt.in, tt.out, got)
		}
	}
}

// tokenProvider は、決まったトークン数を返す Provider。
type tokenProvider struct {
	fakeProvider
	in, out int
}

func (p *tokenProvider) Complete(ctx context.Context, req Request) (Response, error) {
	res, err := p.fakeProvider.Complete(ctx, req)
	res.InputTokens, res.OutputTokens = p.in, p.out
	return res, err
}

// Issue #62: 応答のトークン数が上限に届いていたら、切り捨てられた入力での結果として保存しない。
func TestAnalyzerRejectsTruncatedInput(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name    string
		in, out int
		want    string
	}{
		{"上限に届いた", 8195, 0, store.StatusFailed},
		{"上限の手前", 900, 1200, store.StatusSucceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &tokenProvider{fakeProvider: fakeProvider{text: validOutput(`[]`)}, in: tt.in, out: tt.out}
			a, st, ws := newAnalyzer(t, p)
			writeSource(t, ws, "u1/app.py", "import os\n\nresult = eval(user_input)\n")
			f := findByRule(t, seedFindings(t, st), "eval")
			if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "test-model", "", ""); err != nil {
				t.Fatal(err)
			}
			id, err := a.EnqueueFinding(ctx, f.ID)
			if err != nil {
				t.Fatal(err)
			}
			a.execute(ctx, id)
			an, err := st.GetAnalysis(ctx, id)
			if err != nil || an.Status != tt.want {
				t.Fatalf("analysis = %+v, err = %v", an, err)
			}
			if tt.want == store.StatusFailed && (an.Error != errContextExceeded.Error() || an.Summary != "" || an.InputTokens != tt.in) {
				t.Fatalf("失敗の記録: %+v", an)
			}
			if p.reqs[0].MaxTokens != maxOutputTokens {
				t.Fatalf("MaxTokens = %d", p.reqs[0].MaxTokens)
			}
		})
	}
}
