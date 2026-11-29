// Package upload はアップロードされたファイルの検証、保存、展開を行う。
// 取り込むファイルは信頼できない入力として扱う（要件定義書 v3「入力値検証」「ファイルアップロード制御」）。
package upload

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Kind はアップロードの種類。
const (
	KindZip   = "zip"
	KindTarGz = "tar.gz"
	KindFile  = "file"
	// KindGit は Git の URL から取り込んだもの（Issue #73。取り込みは #194 で削除した。前に取り込んだ版の記録に残る）。
	// 元のファイルは無く、展開済みのソースだけを持つ。
	KindGit = "git"
)

// 上限の既定値（要件定義書 v3「アップロードの制限」「入力値検証」）。
const (
	MaxUploadBytes   int64 = 2 << 30 // 2GB
	MaxExtractBytes  int64 = 2 << 30 // 展開後の合計 2GB
	MaxExtractFiles        = 200_000
	MaxFileNameBytes       = 255
)

// allowedExts は 要件定義書 v3「アップロードの制限」で許可された拡張子。
// .tar.gz は二重拡張子のため extOf で別に扱う。
var allowedExts = map[string]bool{
	".zip": true, ".tar.gz": true,
	".txt": true, ".json": true, ".yaml": true, ".yml": true, ".md": true,
	".py": true, ".js": true, ".go": true, ".java": true, ".c": true, ".cpp": true, ".cs": true,
	".sh": true, ".dockerfile": true, ".tf": true, ".tfvars": true, ".sql": true, ".env": true,
}

// InvalidError は利用者に見せてよい検証エラー。
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return e.Msg }

func invalid(msg string) error { return &InvalidError{Msg: msg} }

// IsInvalid は err が利用者に見せてよい検証エラーかを返す。
func IsInvalid(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie)
}

// extOf はファイル名の拡張子を小文字で返す。".env" のようにドットで始まる名前はその名前全体を拡張子とみなす。
func extOf(name string) string {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, ".tar.gz") {
		return ".tar.gz"
	}
	i := strings.LastIndex(n, ".")
	if i < 0 {
		return ""
	}
	return n[i:]
}

// CheckName はファイル名を検証し、拡張子と種類を返す。
func CheckName(name string) (ext, kind string, err error) {
	if name == "" || len(name) > MaxFileNameBytes || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return "", "", invalid("ファイル名が不正です")
	}
	ext = extOf(name)
	if !allowedExts[ext] {
		return "", "", invalid("この拡張子のファイルはアップロードできません")
	}
	switch ext {
	case ".zip":
		return ext, KindZip, nil
	case ".tar.gz":
		return ext, KindTarGz, nil
	default:
		return ext, KindFile, nil
	}
}

// contentSniffer はファイルの内容を流しながら確認する。拡張子だけでなく内容で形式を確かめる。
type contentSniffer struct {
	kind  string
	head  []byte // 先頭の数バイト
	carry []byte // 前のチャンクの末尾にあった、途中で切れた UTF-8 文字
	bad   bool
}

func newSniffer(kind string) *contentSniffer { return &contentSniffer{kind: kind} }

func (s *contentSniffer) Write(p []byte) (int, error) {
	if len(s.head) < 8 {
		need := 8 - len(s.head)
		s.head = append(s.head, p[:min(need, len(p))]...)
	}
	if s.kind == KindFile && !s.bad {
		s.checkText(p)
	}
	return len(p), nil
}

// checkText はテキストファイルとして妥当か（UTF-8 として正しく、NUL を含まない）を確かめる。
func (s *contentSniffer) checkText(p []byte) {
	if bytes.IndexByte(p, 0) >= 0 {
		s.bad = true
		return
	}
	buf := append(s.carry, p...)
	// 末尾の不完全な文字は次のチャンクに回す
	cut := len(buf)
	for i := 1; i <= utf8.UTFMax && i <= len(buf); i++ {
		b := buf[len(buf)-i]
		if utf8.RuneStart(b) {
			if !utf8.FullRune(buf[len(buf)-i:]) {
				cut = len(buf) - i
			}
			break
		}
	}
	if !utf8.Valid(buf[:cut]) {
		s.bad = true
		return
	}
	s.carry = append([]byte(nil), buf[cut:]...)
}

// verify は内容が種類と一致するかを返す。
func (s *contentSniffer) verify() error {
	switch s.kind {
	case KindZip:
		if !bytes.HasPrefix(s.head, []byte("PK\x03\x04")) && !bytes.HasPrefix(s.head, []byte("PK\x05\x06")) {
			return invalid("ZIP 形式ではありません")
		}
	case KindTarGz:
		if !bytes.HasPrefix(s.head, []byte{0x1f, 0x8b}) {
			return invalid("gzip 形式ではありません")
		}
	default:
		if s.bad || len(s.carry) > 0 {
			return invalid("テキストファイル（UTF-8）ではありません")
		}
	}
	return nil
}

var _ io.Writer = (*contentSniffer)(nil)
