package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// RemoveUpload は保存名にディレクトリを含むものを受け付けず、uploads/ の外のファイルを消さない（Issue #17）。
func TestRemoveUploadRejectsPaths(t *testing.T) {
	w, err := New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.EnsureProject(1); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(w.ProjectDir(1), "victim")
	if err := os.WriteFile(victim, []byte("x"), FilePerm); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		storedName string
	}{
		{"空", ""},
		{"親ディレクトリ", ".."},
		{"カレント", "."},
		{"親を指すパス", "../victim"},
		{"サブディレクトリ", filepath.Join("a", "b.py")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := w.RemoveUpload(1, 1, tt.storedName); err == nil {
				t.Fatal("エラーにならない")
			}
			if _, err := os.Stat(victim); err != nil {
				t.Fatalf("uploads/ の外のファイルが消えた: %v", err)
			}
		})
	}
}

// ファイルが既に無くてもエラーにしない（途中で失敗した削除をやり直せるように）。
func TestRemoveUploadMissingFiles(t *testing.T) {
	w, err := New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.EnsureProject(1); err != nil {
		t.Fatal(err)
	}
	if err := w.RemoveUpload(1, 7, "abc.py"); err != nil {
		t.Fatal(err)
	}
}

// Issue #144: 同じ番号のフォルダーが既にあれば、プロジェクトのフォルダーを作らず、中身にも触れない。
func TestCreateProjectRefusesExistingDir(t *testing.T) {
	w, err := New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.CreateProject(1); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{w.UploadsDir(1), w.SourceDir(1), w.TmpDir(1)} {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("%s が無い: %v", d, err)
		}
	}
	old := filepath.Join(w.UploadSourceDir(1, 3), "app.py")
	if err := os.MkdirAll(filepath.Dir(old), DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), FilePerm); err != nil {
		t.Fatal(err)
	}
	if err := w.CreateProject(1); !errors.Is(err, ErrProjectDirExists) {
		t.Fatalf("err = %v, want ErrProjectDirExists", err)
	}
	if b, err := os.ReadFile(old); err != nil || string(b) != "old" { //nolint:gosec // G304: テストが一時ディレクトリに作ったファイル
		t.Fatalf("残っていたファイルが変わった: %q, %v", b, err)
	}
}

// Issue #144: projects/ の下の、番号の名前のフォルダーだけを返す。
func TestProjectDirIDs(t *testing.T) {
	w, err := New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"1", "12", "01", "0", "-3", "abc", "7x"} {
		if err := os.MkdirAll(filepath.Join(w.Root, "projects", d), DirPerm); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(w.Root, "projects", "5"), []byte("file"), FilePerm); err != nil {
		t.Fatal(err)
	}
	ids, err := w.ProjectDirIDs()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []int64{1, 12}) {
		t.Fatalf("ids = %v, want [1 12]", ids)
	}
}

// Issue #248: 条件のあるスキャンの木は、起動時（全プロジェクト）と版の削除のとき（そのプロジェクト）に消す。
// データ保存先のパスに glob の記号が入っていても消す。ほかのファイルには触れない。
func TestRemoveScopedSources(t *testing.T) {
	w, err := New(filepath.Join(t.TempDir(), "da[ta]*"))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), DirPerm); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []int64{1, 2} {
		if err := w.EnsureProject(id); err != nil {
			t.Fatal(err)
		}
		mk(filepath.Join(w.ScopedSourceDir(id, 5), "u1", "a.go"))
		mk(filepath.Join(w.UploadSourceDir(id, 1), "a.go"))
	}
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}

	// 版の削除では、そのプロジェクトの木だけを消す。
	if err := w.RemoveUpload(1, 9, "gone.zip"); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(w.ProjectDir(1), "scoped")) || !exists(w.ScopedSourceDir(2, 5)) {
		t.Fatal("版の削除で、そのプロジェクトの木だけが消えていない")
	}

	// 起動時は、全部のプロジェクトの木を消す。展開したソースは残す。
	if err := w.RemoveScopedSources(); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(w.ProjectDir(2), "scoped")) {
		t.Fatal("起動時の削除で木が残っている")
	}
	for _, id := range []int64{1, 2} {
		if !exists(filepath.Join(w.UploadSourceDir(id, 1), "a.go")) {
			t.Fatalf("プロジェクト %d の展開したソースまで消えた", id)
		}
	}
	// プロジェクトがひとつもなくても失敗しない。
	empty, err := New(filepath.Join(t.TempDir(), "empty"))
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.RemoveScopedSources(); err != nil {
		t.Fatal(err)
	}
}
