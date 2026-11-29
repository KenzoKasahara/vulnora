package main

import (
	"os"
	"strings"
	"testing"
)

// 端末でない入力（パイプ、ファイル）からは、今までどおり1行読む（Issue #215）。
func TestReadTokenLine_NotTerminal(t *testing.T) {
	const token = "vln_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	got, err := readTokenLine(strings.NewReader("  " + token + "\r\nnext\n"))
	if err != nil || got != token {
		t.Fatalf("readTokenLine(reader) = %q, %v", got, err)
	}

	// os.Pipe は *os.File だが端末ではないため、表示を止めずにそのまま読む。
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	if _, err := pw.WriteString(token); err != nil { // 改行なしで終わっても読める
		t.Fatal(err)
	}
	pw.Close()
	got, err = readTokenLine(pr)
	if err != nil || got != token {
		t.Fatalf("readTokenLine(pipe) = %q, %v", got, err)
	}
}

func TestReadTokenLine_Limit(t *testing.T) {
	got, err := readTokenLine(strings.NewReader(strings.Repeat("a", maxTokenLine+10) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxTokenLine {
		t.Fatalf("len = %d, want %d", len(got), maxTokenLine)
	}
}
