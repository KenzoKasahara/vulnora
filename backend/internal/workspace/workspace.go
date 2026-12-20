// Package workspace はデータ保存先の配下のディレクトリ構成を扱う。
//
//	<dataDir>/
//	  vulnora.db               前の版（Issue #142 より前）の SQLite の DB。使わない
//	  setup-code               最初のアカウント用の1回限りのコードのハッシュと期限
//	  cli-token                CLI が使う API トークン（`vulnora set-token` で保存する。本人だけが読める）
//	  fingerprint-key          検出結果の識別子（鍵付きハッシュ）の鍵（本人だけが読める）
//	  rules/                   同梱ルール（起動時に書き出す）
//	  trivy-cache/             Trivy の脆弱性DB（update-db で取得）
//	  intel/                   EPSS と KEV のデータ（update-db で取得）
//	  projects/<id>/uploads/   アップロードされたファイル（保存名はサーバーが生成）
//	  projects/<id>/source/u<uploadID>/  スキャン対象（展開済み）
//	  projects/<id>/runs/<runID>/        ツールの生出力
//	  projects/<id>/tmp/       一時ファイル（OS の共有一時ディレクトリは使わない）
//	  projects/<id>/diagram-image.png  構成図の元の画像（Issue #70。読み直して書き出したもの）
package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// DirPerm は本人だけが読み書きできる権限。
const DirPerm = 0o700

// FilePerm は本人だけが読み書きできる権限。
const FilePerm = 0o600

// Workspace はデータ保存先。
type Workspace struct {
	Root string
}

// New はデータ保存先を作り、本人だけが読み書きできるようにする。
func New(root string) (*Workspace, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, DirPerm); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	// 既存のディレクトリでも権限を締める（Windows では効果が限られ、ユーザープロファイル配下の既定 ACL に頼る）。
	_ = os.Chmod(abs, DirPerm)
	for _, d := range []string{"rules", "trivy-cache", "intel", "projects"} {
		if err := os.MkdirAll(filepath.Join(abs, d), DirPerm); err != nil {
			return nil, err
		}
	}
	return &Workspace{Root: abs}, nil
}

// LegacySQLitePath は、DB を PostgreSQL だけにする（Issue #142）より前に使っていた SQLite の DB のパス。
// 残っていれば起動時に知らせる（中身は移さず、消しもしない）。
func (w *Workspace) LegacySQLitePath() string { return filepath.Join(w.Root, "vulnora.db") }

// LegacyTokenPath は、ログインの導入（Issue #79）より前に使っていた共有トークンのファイルのパス。起動時に消す。
func (w *Workspace) LegacyTokenPath() string { return filepath.Join(w.Root, "token") }

// SetupCodePath は、最初のアカウント用のコードのファイルのパス。
func (w *Workspace) SetupCodePath() string { return filepath.Join(w.Root, "setup-code") }

// LegacyLoginCodePath は、ログインの導入（Issue #79）より前に使っていたログインコードのファイルのパス。起動時に消す。
func (w *Workspace) LegacyLoginCodePath() string { return filepath.Join(w.Root, "login-code") }

// CLITokenPath は、CLI が使う API トークンを置くファイルのパス（`vulnora set-token` で保存する）。
func (w *Workspace) CLITokenPath() string { return filepath.Join(w.Root, "cli-token") }

// SecretKeyPath は、TOTP のキーを暗号化して DB に置くための鍵のファイルのパス（Issue #81）。
// 失くすと、有効にしてある TOTP を検証できなくなる（`vulnora reset-password -reset-totp` で解除する）。
func (w *Workspace) SecretKeyPath() string { return filepath.Join(w.Root, "secret-key") }

// FingerprintKeyPath は検出結果の識別子の鍵のファイルのパス。
func (w *Workspace) FingerprintKeyPath() string { return filepath.Join(w.Root, "fingerprint-key") }

// RulesDir は同梱ルールの書き出し先。
func (w *Workspace) RulesDir() string { return filepath.Join(w.Root, "rules") }

// TrivyCacheDir は Trivy の DB キャッシュ。
func (w *Workspace) TrivyCacheDir() string { return filepath.Join(w.Root, "trivy-cache") }

// IntelDir は EPSS と KEV のデータの置き場所（Issue #52）。
func (w *Workspace) IntelDir() string { return filepath.Join(w.Root, "intel") }

// ProjectDir はプロジェクトのワークスペース。
func (w *Workspace) ProjectDir(projectID int64) string {
	return filepath.Join(w.Root, "projects", strconv.FormatInt(projectID, 10))
}

// UploadsDir はアップロードされたファイルの保存先。
func (w *Workspace) UploadsDir(projectID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "uploads")
}

// SourceDir はスキャン対象のルート。
func (w *Workspace) SourceDir(projectID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "source")
}

// SourceVersion は、いまのスキャン対象の版を表す文字列を返す。アップロードごとの展開先（u<uploadID>）の名前を並べたもの。
// アップロードは展開したあと書き換えず、置き換えると ID が変わるので、名前の並びが同じなら中身も同じ。対象が無ければ空。
func (w *Workspace) SourceVersion(projectID int64) (string, error) {
	entries, err := os.ReadDir(w.SourceDir(projectID))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return strings.Join(names, ","), nil
}

// UploadSourceDir はアップロード1件分の展開先。
func (w *Workspace) UploadSourceDir(projectID, uploadID int64) string {
	return filepath.Join(w.SourceDir(projectID), "u"+strconv.FormatInt(uploadID, 10))
}

// RunDir はスキャン1回分の出力先。
func (w *Workspace) RunDir(projectID, runID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "runs", strconv.FormatInt(runID, 10))
}

// RemoveRun はスキャン1回分の生出力を消す（Issue #115。古いスキャンを消すとき）。
func (w *Workspace) RemoveRun(projectID, runID int64) error {
	return os.RemoveAll(w.RunDir(projectID, runID))
}

// ScopedSourceDir は、条件のあるスキャン（Issue #248）で、条件に合うファイルだけを並べたスキャン対象のルート。
// スキャン1回分で、終わったら消す。
func (w *Workspace) ScopedSourceDir(projectID, runID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "scoped", strconv.FormatInt(runID, 10))
}

// RemoveScopedSources は、すべてのプロジェクトの ScopedSourceDir を消す（Issue #248）。
// 起動時に呼び、終了処理の途中で止まって残ったものを消す。ハードリンクが残ると、版を削除したあともファイルの中身が残るため。
// データ保存先のパスに glob の記号が入っていても漏れないよう、Glob ではなく一覧をたどる。
func (w *Workspace) RemoveScopedSources() error {
	entries, err := os.ReadDir(filepath.Join(w.Root, "projects"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		id, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil || !e.IsDir() {
			continue
		}
		errs = append(errs, w.RemoveScoped(id))
	}
	return errors.Join(errs...)
}

// RemoveScoped は、プロジェクトの ScopedSourceDir をすべて消す（Issue #248）。
// スキャンが動いていないときに、版を削除したり置き換えたりしたあとで呼ぶ。
func (w *Workspace) RemoveScoped(projectID int64) error {
	return os.RemoveAll(filepath.Join(w.ProjectDir(projectID), "scoped"))
}

// TmpDir はプロジェクトの一時ディレクトリ。
func (w *Workspace) TmpDir(projectID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "tmp")
}

// DiagramImagePath は構成図の元の画像のパス（Issue #70）。
func (w *Workspace) DiagramImagePath(projectID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "diagram-image.png")
}

// WriteDiagramImage は構成図の元の画像を保存する。同じプロジェクトの tmp/ に書いてから置き換えるので、途中までのファイルは残らない。
func (w *Workspace) WriteDiagramImage(projectID int64, data []byte) error {
	if err := w.EnsureProject(projectID); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(w.TmpDir(projectID), "diagram-image-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr, os.Chmod(name, FilePerm)); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, w.DiagramImagePath(projectID)); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// RemoveDiagramImage は構成図の元の画像を消す。無ければ何もしない。
func (w *Workspace) RemoveDiagramImage(projectID int64) error {
	if err := os.Remove(w.DiagramImagePath(projectID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// TransmissionPath は、外部 AI に送る内容（ペイロード）の保存先（Issue #6）。プロジェクトを消すと一緒に消える。
func (w *Workspace) TransmissionPath(projectID, transmissionID int64) string {
	return filepath.Join(w.ProjectDir(projectID), "ai-transmissions", strconv.FormatInt(transmissionID, 10)+".json")
}

// WriteTransmission は、外部 AI に送る内容を保存する。tmp/ に書いてから置き換えるので、途中までのファイルは残らない。
// すでにあるファイルは上書きしない（送った内容の記録を書き換えないため）。
func (w *Workspace) WriteTransmission(projectID, transmissionID int64, data []byte) error {
	if err := w.EnsureProject(projectID); err != nil {
		return err
	}
	dst := w.TransmissionPath(projectID, transmissionID)
	if err := os.MkdirAll(filepath.Dir(dst), DirPerm); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("transmission %d already exists", transmissionID)
	}
	tmp, err := os.CreateTemp(w.TmpDir(projectID), "transmission-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr, os.Chmod(name, FilePerm)); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, dst); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// ReadTransmission は、保存した外部 AI に送る内容を読む。
func (w *Workspace) ReadTransmission(projectID, transmissionID int64) ([]byte, error) {
	return os.ReadFile(w.TransmissionPath(projectID, transmissionID))
}

// EnsureProject はプロジェクトのディレクトリを作る。
func (w *Workspace) EnsureProject(projectID int64) error {
	for _, d := range []string{w.UploadsDir(projectID), w.SourceDir(projectID), w.TmpDir(projectID), filepath.Join(w.ProjectDir(projectID), "runs")} {
		if err := os.MkdirAll(d, DirPerm); err != nil {
			return err
		}
	}
	return nil
}

// ErrProjectDirExists は、新しく作るプロジェクトのフォルダーが既にあることを表す（Issue #144）。
var ErrProjectDirExists = errors.New("project dir already exists")

// CreateProject は、新しく作ったプロジェクトのフォルダーを作る。同じ番号のフォルダーが既にあれば ErrProjectDirExists を返し、
// 中身には触れない（Issue #144）。DB を作り直したあとに前のデータ保存先を使うと、番号が振り直されて古いフォルダーとぶつかり、
// 古いアップロードがスキャンに混ざるため。
func (w *Workspace) CreateProject(projectID int64) error {
	if err := os.Mkdir(w.ProjectDir(projectID), DirPerm); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrProjectDirExists
		}
		return err
	}
	return w.EnsureProject(projectID)
}

// ProjectDirIDs は、projects/ の下にあるプロジェクトのフォルダーの番号を返す（Issue #144。起動時に DB と突き合わせる）。
// 番号でない名前は無視する。
func (w *Workspace) ProjectDirIDs() ([]int64, error) {
	entries, err := os.ReadDir(filepath.Join(w.Root, "projects"))
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != e.Name() {
			continue
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// RemoveProject はプロジェクトのファイルをすべて削除する（要件定義書 v3「データの保持期間」）。
func (w *Workspace) RemoveProject(projectID int64) error {
	return os.RemoveAll(w.ProjectDir(projectID))
}

// RemoveUpload はアップロード1件分のファイル（元のファイルと展開済みのソース）を削除する（Issue #17）。
//
// 展開済みのソースは、まずプロジェクトの tmp/ に名前を変えて移してから消す。名前の変更は一度に終わるため、
// 削除の途中でも source/ の下に中途半端なディレクトリが残らない。
// storedName はサーバーが付けた保存名で、ディレクトリを含む名前は受け付けない。
func (w *Workspace) RemoveUpload(projectID, uploadID int64, storedName string) error {
	if storedName == "" || filepath.Base(storedName) != storedName || storedName == "." || storedName == ".." {
		return fmt.Errorf("invalid stored name")
	}
	var errs []error
	src := w.UploadSourceDir(projectID, uploadID)
	if _, err := os.Lstat(src); err == nil {
		if err := os.MkdirAll(w.TmpDir(projectID), DirPerm); err != nil {
			return err
		}
		trash, err := os.MkdirTemp(w.TmpDir(projectID), "delete-")
		if err != nil {
			return err
		}
		if err := os.Rename(src, filepath.Join(trash, "x")); err != nil {
			errs = append(errs, err)
		}
		errs = append(errs, os.RemoveAll(trash))
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := os.Remove(filepath.Join(w.UploadsDir(projectID), storedName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	// 条件のあるスキャンの木（Issue #248）が残っていれば消す。ハードリンクが残ると、版の中身が残るため。
	// 呼び出し側は、スキャンが動いていないことを確かめてから呼ぶ。
	errs = append(errs, w.RemoveScoped(projectID))
	return errors.Join(errs...)
}
