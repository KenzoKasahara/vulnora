package document

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		file     string
		data     string
		wantErr  bool
		wantName string
		wantFmt  string
		wantBody string
	}{
		{name: "Markdown", file: "spec.md", data: "# 仕様\n本文\n", wantName: "spec.md", wantFmt: FormatMarkdown, wantBody: "# 仕様\n本文\n"},
		{name: "テキスト", file: "手順.txt", data: "手順", wantName: "手順.txt", wantFmt: FormatText, wantBody: "手順"},
		{name: "拡張子は大文字でもよい", file: "README.MD", data: "x", wantName: "README.MD", wantFmt: FormatMarkdown, wantBody: "x"},
		{name: "改行をそろえ、BOM を外す", file: "a.txt", data: "\ufeffa\r\nb\rc", wantName: "a.txt", wantFmt: FormatText, wantBody: "a\nb\nc"},
		{name: "タブと改ページは通す", file: "a.txt", data: "a\tb\fc", wantName: "a.txt", wantFmt: FormatText, wantBody: "a\tb\fc"},
		{name: "ディレクトリを除く", file: "../../etc/spec.md", data: "x", wantName: "spec.md", wantFmt: FormatMarkdown, wantBody: "x"},
		{name: "Windows のパスを除く", file: `C:\docs\spec.md`, data: "x", wantName: "spec.md", wantFmt: FormatMarkdown, wantBody: "x"},
		{name: "HTML らしい中身もテキストとして受け取る", file: "a.md", data: "<script>alert(1)</script>", wantName: "a.md", wantFmt: FormatMarkdown, wantBody: "<script>alert(1)</script>"},
		{name: "上限ちょうど", file: "a.txt", data: strings.Repeat("a", MaxUploadBytes), wantName: "a.txt", wantFmt: FormatText, wantBody: strings.Repeat("a", MaxUploadBytes)},

		{name: "PDF", file: "spec.pdf", data: "%PDF-1.7", wantErr: true},
		{name: "Word", file: "spec.docx", data: "PK", wantErr: true},
		{name: "画像", file: "arch.png", data: "\x89PNG", wantErr: true},
		{name: "拡張子なし", file: "spec", data: "x", wantErr: true},
		{name: "拡張子だけ偽ったバイナリ", file: "spec.md", data: "\x89PNG\r\n\x1a\n", wantErr: true},
		{name: "NUL を含む", file: "spec.txt", data: "a\x00b", wantErr: true},
		{name: "制御文字を含む", file: "spec.txt", data: "a\x1b[31mb", wantErr: true},
		{name: "UTF-8 でない", file: "spec.txt", data: "\x83\x65\x83\x58\x83\x67", wantErr: true},
		{name: "空", file: "spec.md", data: "", wantErr: true},
		{name: "空白だけ", file: "spec.md", data: " \n\t\n", wantErr: true},
		{name: "大きすぎる", file: "spec.txt", data: strings.Repeat("a", MaxUploadBytes+1), wantErr: true},
		{name: "ファイル名なし", file: "", data: "x", wantErr: true},
		{name: "ディレクトリだけ", file: "docs/", data: "x", wantErr: true},
		{name: "ファイル名に制御文字", file: "a\nb.md", data: "x", wantErr: true},
		{name: "ファイル名が長すぎる", file: strings.Repeat("あ", 253) + ".md", data: "x", wantErr: true},
		{name: "ファイル名が UTF-8 でない", file: "\xff.md", data: "x", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.file, []byte(tt.data))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("エラーにならなかった: %+v", got.Name)
				}
				if !IsInvalid(err) {
					t.Fatalf("利用者向けのエラーでない: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Name != tt.wantName || got.Format != tt.wantFmt || got.Body != tt.wantBody {
				t.Fatalf("got = {%q %q %d バイト}", got.Name, got.Format, len(got.Body))
			}
		})
	}
}
