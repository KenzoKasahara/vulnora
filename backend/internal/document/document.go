// Package document は、プロジェクトに登録する文書（仕様書など）を検証する（Issue #60）。
//
// 受け付けるのはテキスト（.md、.txt）だけ。PDF や Word、画像は扱わない。
// アップロードされたファイルは信頼できない入力として扱い、拡張子だけでなく内容も確かめる。
// 本文は解釈しない（Markdown を HTML に変換しない）。画面でもテキストのまま表示する。
package document

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 上限。
const (
	// MaxUploadBytes は受け付ける文書のファイルの上限。
	MaxUploadBytes = 1 << 20
	// maxNameRunes はファイル名の長さの上限。
	maxNameRunes = 255
)

// 文書の形式。
const (
	FormatMarkdown = "md"
	FormatText     = "txt"
)

// InvalidError は利用者に見せてよい検証エラー。
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return e.Msg }

func invalid(msg string) error { return &InvalidError{Msg: msg} }

// IsInvalid は err が利用者に見せてよい検証エラーかを返す。
func IsInvalid(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie)
}

// Parsed は検証を通った文書。
type Parsed struct {
	// Name はディレクトリを除いたファイル名。表示にだけ使い、パスとしては使わない。
	Name   string
	Format string
	// Body は本文。改行は \n にそろえてある。
	Body string
}

// Parse はアップロードされた文書のファイルを検証する。
func Parse(name string, data []byte) (Parsed, error) {
	name, format, err := parseName(name)
	if err != nil {
		return Parsed{}, err
	}
	if len(data) > MaxUploadBytes {
		return Parsed{}, invalid("ファイルサイズが上限（1MB）を超えています")
	}
	if !utf8.Valid(data) {
		return Parsed{}, invalid("テキストファイル（UTF-8）ではありません")
	}
	body := strings.TrimPrefix(string(data), "\xef\xbb\xbf") // UTF-8 の BOM
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	for _, c := range body {
		// 改行、タブ、改ページ以外の制御文字があれば、テキストではない（バイナリ）とみなす。
		if c != '\n' && c != '\t' && c != '\f' && unicode.IsControl(c) {
			return Parsed{}, invalid("テキストファイルではありません（制御文字が含まれています）")
		}
	}
	if strings.TrimSpace(body) == "" {
		return Parsed{}, invalid("文書が空です")
	}
	return Parsed{Name: name, Format: format, Body: body}, nil
}

// parseName はファイル名からディレクトリを除き、拡張子から形式を決める。
func parseName(name string) (base, format string, err error) {
	if !utf8.ValidString(name) {
		return "", "", invalid("ファイル名が不正です")
	}
	// ブラウザによってはパスごと送ってくる。区切りは OS によらず両方を見る。
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || utf8.RuneCountInString(name) > maxNameRunes {
		return "", "", invalid("ファイル名が不正です")
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "", "", invalid("ファイル名に制御文字は使えません")
		}
	}
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".md"):
		format = FormatMarkdown
	case strings.HasSuffix(lower, ".txt"):
		format = FormatText
	default:
		return "", "", invalid("文書は .md か .txt でアップロードしてください")
	}
	return name, format, nil
}
