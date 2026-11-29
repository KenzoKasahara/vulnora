// Package diagram はシステム構成図（Mermaid）を用意する（Issue #37）。
//
// 入手元は3通りある。
//   - リポジトリにすでにある図を探す（FindCandidates）
//   - 利用者が別途アップロードした図を検証する（ParseUpload）
//   - IaC から、無ければソースから作成する（Generate）
//
// 取り込んだリポジトリとアップロードされたファイルは信頼できない入力として扱う。
// ファイルは os.Root 経由で読み、スキャン対象の外やシンボリックリンクは読まない。対象のコードは実行しない。
package diagram

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 上限。
const (
	// MaxMermaidBytes は保存する Mermaid のテキストの上限。Mermaid 自体が描画を拒否する大きさ（5万文字）に合わせる。
	MaxMermaidBytes = 50_000
	// MaxUploadBytes はアップロードで受け付ける構成図のファイルの上限。
	MaxUploadBytes = 1 << 20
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

// diagramTypes は構成図として受け付ける Mermaid の図の種類（先頭のキーワード）。
var diagramTypes = map[string]bool{
	"flowchart": true, "graph": true,
	"architecture-beta": true, "architecture": true,
	"block-beta": true, "block": true,
	"c4context": true, "c4container": true, "c4component": true, "c4dynamic": true, "c4deployment": true,
	"sequencediagram": true, "classdiagram": true, "statediagram": true, "statediagram-v2": true,
	"erdiagram": true, "requirementdiagram": true, "mindmap": true,
}

// Normalize は Mermaid のテキストを検証し、改行をそろえて返す。
// 内容の正しさ（構文）までは見ない。描画できるかは画面の Mermaid が確かめる。
func Normalize(text string) (string, error) {
	if !utf8.ValidString(text) {
		return "", invalid("構成図が UTF-8 のテキストではありません")
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.TrimSpace(text)
	if text == "" {
		return "", invalid("構成図が空です")
	}
	if len(text) > MaxMermaidBytes {
		return "", invalid("構成図が大きすぎます（上限は5万バイト）")
	}
	for _, c := range text {
		if c != '\n' && c != '\t' && unicode.IsControl(c) {
			return "", invalid("構成図に制御文字が含まれています")
		}
	}
	// ダウンロードする Markdown のコードブロックを壊さないようにする。
	if strings.Contains(text, "```") {
		return "", invalid("構成図に ``` を含めることはできません")
	}
	if !diagramTypes[firstKeyword(text)] {
		return "", invalid("Mermaid の構成図として読めません（flowchart、architecture-beta、C4Context などで始めてください）")
	}
	return text, nil
}

// firstKeyword は図の種類を表す先頭のキーワードを小文字で返す。
// 先頭の空行、コメント（%%）、フロントマター（--- で囲んだ部分）は読み飛ばす。
func firstKeyword(text string) string {
	inFront := false
	for i, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if i == 0 && t == "---" {
			inFront = true
			continue
		}
		if inFront {
			if t == "---" {
				inFront = false
			}
			continue
		}
		if t == "" || strings.HasPrefix(t, "%%") {
			continue
		}
		word, _, _ := strings.Cut(t, " ")
		word, _, _ = strings.Cut(word, "\t")
		return strings.ToLower(strings.TrimSuffix(word, ";"))
	}
	return ""
}

// extractBlocks は Markdown から Mermaid のコードブロック（```mermaid か ~~~mermaid）の中身を取り出す。
func extractBlocks(markdown string) []string {
	var out []string
	var cur []string
	fence := "" // 開いているブロックの区切り。開いていなければ空
	markdown = strings.ReplaceAll(markdown, "\r\n", "\n")
	for line := range strings.SplitSeq(markdown, "\n") {
		t := strings.TrimSpace(line)
		if fence == "" {
			for _, mark := range []string{"```", "~~~"} {
				if !strings.HasPrefix(t, mark) {
					continue
				}
				n := len(t) - len(strings.TrimLeft(t, mark[:1]))
				if strings.EqualFold(strings.TrimSpace(t[n:]), "mermaid") {
					fence, cur = t[:n], nil
				}
			}
			continue
		}
		if strings.HasPrefix(t, fence) && strings.Trim(t, fence[:1]) == "" {
			out = append(out, strings.Join(cur, "\n"))
			fence = ""
			continue
		}
		cur = append(cur, line)
	}
	return out
}

// ParseUpload はアップロードされた構成図のファイルを検証し、Mermaid のテキストを返す。
// 受け付けるのは .mmd と、Mermaid のコードブロックを含む .md だけ。画像は扱わない。
// 拡張子だけでなく内容も確かめる。.md に複数のブロックがあるときは、最初の妥当なものを使う。
func ParseUpload(name string, data []byte) (string, error) {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) {
		return "", invalid("ファイル名が不正です")
	}
	if len(data) > MaxUploadBytes {
		return "", invalid("ファイルサイズが上限（1MB）を超えています")
	}
	if !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return "", invalid("テキストファイル（UTF-8）ではありません")
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".mmd":
		return Normalize(string(data))
	case ".md":
		blocks := extractBlocks(string(data))
		if len(blocks) == 0 {
			return "", invalid("Markdown の中に Mermaid のコードブロック（```mermaid）がありません")
		}
		var firstErr error
		for _, b := range blocks {
			text, err := Normalize(b)
			if err == nil {
				return text, nil
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return "", firstErr
	default:
		return "", invalid("構成図は .mmd か、Mermaid のコードブロックを含む .md でアップロードしてください")
	}
}
