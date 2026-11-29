package upload

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// Ingester はアップロードを受け取り、保存して展開する。
type Ingester struct {
	Store *store.Store
	WS    *workspace.Workspace
	// 上限。テストで小さくできるようにフィールドにする。
	MaxUploadBytes  int64
	MaxExtractBytes int64
	MaxExtractFiles int
}

// NewIngester は既定の上限で Ingester を作る。
func NewIngester(st *store.Store, ws *workspace.Workspace) *Ingester {
	return &Ingester{Store: st, WS: ws, MaxUploadBytes: MaxUploadBytes, MaxExtractBytes: MaxExtractBytes, MaxExtractFiles: MaxExtractFiles}
}

// Ingest は1ファイルを受け取る。r は呼び出し側で読み込み量を制限しておくこと。
//
// 流れ: 一時ファイルへ保存（サイズ、SHA-256、内容の確認） → 一時ディレクトリへ展開
// → DB に記録 → uploads/ と source/u<ID>/ へ移す。途中で失敗したら一時ファイルを消す。
func (in *Ingester) Ingest(ctx context.Context, projectID int64, originalName string, r io.Reader) (store.Upload, error) {
	// ブラウザによってはパスつきで送ってくるため、最後の要素だけを使う。
	originalName = baseName(originalName)
	ext, kind, err := CheckName(originalName)
	if err != nil {
		return store.Upload{}, err
	}
	if err := in.WS.EnsureProject(projectID); err != nil {
		return store.Upload{}, err
	}
	tmpDir, err := os.MkdirTemp(in.WS.TmpDir(projectID), "upload-")
	if err != nil {
		return store.Upload{}, err
	}
	defer os.RemoveAll(tmpDir)

	// 保存名はサーバーで生成する（要件定義書 v3「ファイルアップロード制御」）。
	storedName, err := randomName(ext)
	if err != nil {
		return store.Upload{}, err
	}
	rawPath := filepath.Join(tmpDir, storedName)
	size, sum, err := in.save(rawPath, kind, r)
	if err != nil {
		return store.Upload{}, err
	}

	extracted := filepath.Join(tmpDir, "x")
	if err := os.Mkdir(extracted, workspace.DirPerm); err != nil {
		return store.Upload{}, err
	}
	ex := &extractor{dest: extracted, maxBytes: in.MaxExtractBytes, maxFiles: in.MaxExtractFiles}
	switch kind {
	case KindZip:
		err = ex.zip(rawPath)
	case KindTarGz:
		err = ex.tarGz(rawPath)
	default:
		err = copySingle(rawPath, filepath.Join(extracted, sourceName(originalName, ext)))
		ex.stats.Files = 1
	}
	if err != nil {
		return store.Upload{}, err
	}
	if err := ctx.Err(); err != nil {
		return store.Upload{}, err
	}

	u, err := in.Store.CreateUpload(ctx, store.Upload{
		ProjectID: projectID, OriginalName: originalName, StoredName: storedName, Kind: kind,
		SizeBytes: size, SHA256: sum, FileCount: ex.stats.Files, SkippedCount: ex.stats.Skipped,
	})
	if err != nil {
		return store.Upload{}, err
	}
	if err := os.Rename(rawPath, filepath.Join(in.WS.UploadsDir(projectID), storedName)); err != nil {
		return store.Upload{}, fmt.Errorf("move upload: %w", err)
	}
	if err := os.Rename(extracted, in.WS.UploadSourceDir(projectID, u.ID)); err != nil {
		return store.Upload{}, fmt.Errorf("move source: %w", err)
	}
	return u, nil
}

// save は r を path に書き、サイズと SHA-256 を返す。上限を超えたら中断する。
func (in *Ingester) save(path, kind string, r io.Reader) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, workspace.FilePerm) //nolint:gosec // G304: path はワークスペース内で、ファイル名はサーバーが生成する
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	sn := newSniffer(kind)
	n, copyErr := io.Copy(io.MultiWriter(f, h, sn), io.LimitReader(r, in.MaxUploadBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return 0, "", invalid("アップロードを受信できませんでした")
	}
	if closeErr != nil {
		return 0, "", closeErr
	}
	if n > in.MaxUploadBytes {
		return 0, "", invalid("ファイルサイズが上限（2GB）を超えています")
	}
	if n == 0 && kind != KindFile {
		return 0, "", invalid("空のファイルです")
	}
	if err := sn.verify(); err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func copySingle(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: src、dst はワークスペース内のパス
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, workspace.FilePerm) //nolint:gosec // G304: 同上
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func randomName(ext string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b) + ext, nil
}

func baseName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return name
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// sourceName はスキャン対象に置くときの名前。検出結果で元のファイルが分かるよう元の名前を残すが、
// 使える文字を絞る。保存名（uploads/ 配下）はサーバーが生成したものを使う。
func sourceName(original, ext string) string {
	n := unsafeChars.ReplaceAllString(original, "_")
	if strings.EqualFold(n, ext) {
		// ".env" のように名前全体が拡張子のもの
		return ext
	}
	n = strings.TrimLeft(n, ".")
	if n == "" || !strings.HasSuffix(strings.ToLower(n), ext) {
		n += ext
	}
	return n
}
