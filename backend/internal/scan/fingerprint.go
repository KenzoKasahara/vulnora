package scan

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 同じ検出かどうかを判定する識別子（fingerprint）を作る（Issue #15）。
//
// 判定に使うもの:
//   - SCA: ツール、ルール（CVE など）、パッケージ名、マニフェストのファイル。インストール済みの版は使わない
//     （版を上げても脆弱なままなら、同じ問題として扱い、ステータスを引き継ぐ）
//   - それ以外: ツール、ルール、ファイル、該当行の内容（前後の空白を除く）。行番号は使わない
//     （上に行を足すと番号がずれるため）。行を読めないときは、行の内容の代わりにメッセージを使う
//   - ファイルのパスからは、アップロードごとのディレクトリ（u<アップロードID>/）を外す。
//     同じリポジトリの新しい版を上げ直したときに、同じファイルとして扱うため
//   - 同じファイルに同じ内容の検出が複数あるときは、出てきた順の番号を足して区別する
//
// 値は鍵付きハッシュ（HMAC-SHA256）にする。Secrets の該当行にはシークレットの値が含まれるため、
// 鍵を持たない人が DB の値から元の行を総当たりで割り出せないようにする（要件定義書 v3「ログのマスキング」）。
// 鍵はデータ保存先に本人だけが読める権限で置く。

// fingerprintKeyBytes は鍵の長さ。
const fingerprintKeyBytes = 32

// 該当行を読むときの上限。超えたら行の内容は使わない。
const (
	maxFingerprintFileBytes = 10 << 20
	maxFingerprintLines     = 200
)

// LoadOrCreateFingerprintKey は鍵を読み、無ければ作る。
func LoadOrCreateFingerprintKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: path はワークスペースが決める鍵ファイルで、利用者の入力ではない
	if err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(key) != fingerprintKeyBytes {
			return nil, fmt.Errorf("識別子の鍵ファイルの形式が不正です: %s", path)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, fingerprintKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: 同上
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}

// uploadDirRe はスキャン対象の直下にあるアップロードごとのディレクトリ。
var uploadDirRe = regexp.MustCompile(`^(u[0-9]+)/(.+)$`)

// splitUpload は u1/src/app.py を u1 と src/app.py に分ける。
func splitUpload(p string) (upload, rest string) {
	if m := uploadDirRe.FindStringSubmatch(p); m != nil {
		return m[1], m[2]
	}
	return "", p
}

// Fingerprinter は1回のスキャンで識別子を付ける。該当行を読むため、スキャン対象のルートを開く。
type Fingerprinter struct {
	key   []byte
	root  *os.Root
	lines map[string][]string // ファイルごとの行（読めなかったファイルは nil）
}

// NewFingerprinter は sourceDir の中だけを読む Fingerprinter を作る。Close で閉じる。
// os.Root を使い、シンボリックリンクや .. でスキャン対象の外を読まない。
func NewFingerprinter(key []byte, sourceDir string) (*Fingerprinter, error) {
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, err
	}
	return &Fingerprinter{key: key, root: root, lines: map[string][]string{}}, nil
}

// NewSCAFingerprinter は、スキャン対象を開かない Fingerprinter を作る（Issue #76）。
// SBOM の再照合で使う。SCA の識別子はファイルの中身を使わないので、スキャン対象が無くても付けられる。
func NewSCAFingerprinter(key []byte) *Fingerprinter {
	return &Fingerprinter{key: key, lines: map[string][]string{}}
}

// Close はスキャン対象のルートを閉じる。
func (f *Fingerprinter) Close() error {
	if f.root == nil {
		return nil
	}
	return f.root.Close()
}

// Assign は検出結果に識別子を付ける。
func (f *Fingerprinter) Assign(findings []store.Finding) {
	seen := map[string]int{}
	for i := range findings {
		x := &findings[i]
		upload, rest := splitUpload(x.FilePath)
		var parts []string
		if x.Category == CategorySCA {
			parts = []string{x.Tool, x.Category, x.RuleID, x.PackageName, rest}
		} else {
			parts = []string{x.Tool, x.Category, x.RuleID, rest, f.content(x)}
		}
		base := strings.Join(parts, "\x00")
		k := upload + "\x00" + base
		n := seen[k]
		seen[k] = n + 1
		mac := hmac.New(sha256.New, f.key)
		mac.Write([]byte(base + "\x00" + strconv.Itoa(n)))
		x.Fingerprint = hex.EncodeToString(mac.Sum(nil))
	}
}

// content は該当行の内容（各行の前後の空白を除いて改行でつないだもの）を返す。読めなければメッセージを使う。
func (f *Fingerprinter) content(x *store.Finding) string {
	if x.StartLine != nil && x.FilePath != "" {
		end := *x.StartLine
		if x.EndLine != nil && *x.EndLine > end {
			end = *x.EndLine
		}
		if end-*x.StartLine < maxFingerprintLines {
			if ls := f.fileLines(x.FilePath); ls != nil && end <= len(ls) {
				out := make([]string, 0, end-*x.StartLine+1)
				for _, l := range ls[*x.StartLine-1 : end] {
					out = append(out, strings.TrimSpace(l))
				}
				return "lines:" + strings.Join(out, "\n")
			}
		}
	}
	return "message:" + x.Message
}

// fileLines はファイルの行を返す。読めない、大きすぎる、スキャン対象の外を指すなら nil。
func (f *Fingerprinter) fileLines(rel string) []string {
	if ls, ok := f.lines[rel]; ok {
		return ls
	}
	f.lines[rel] = nil
	p := filepath.FromSlash(rel)
	if f.root == nil || !filepath.IsLocal(p) {
		return nil
	}
	file, err := f.root.Open(p)
	if err != nil {
		return nil
	}
	defer file.Close()
	if st, err := file.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > maxFingerprintFileBytes {
		return nil
	}
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64<<10), maxFingerprintFileBytes)
	var ls []string
	for sc.Scan() {
		ls = append(ls, sc.Text())
	}
	if sc.Err() != nil {
		return nil
	}
	f.lines[rel] = ls
	return ls
}
