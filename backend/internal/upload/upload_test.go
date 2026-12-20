package upload

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

func TestCheckName(t *testing.T) {
	tests := []struct {
		name, wantKind string
		ok             bool
	}{
		{"app.py", KindFile, true},
		{"repo.zip", KindZip, true},
		{"repo.TAR.GZ", KindTarGz, true},
		{".env", KindFile, true},
		{"prod.env", KindFile, true},
		{"main.tf", KindFile, true},
		{"build.dockerfile", KindFile, true},
		{"app.exe", "", false},
		{"lib.so", "", false},
		{"Dockerfile", "", false},
		{"noext", "", false},
		{"", "", false},
		{"a\x00.py", "", false},
		{strings.Repeat("a", 300) + ".py", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, kind, err := CheckName(tt.name)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, ok = %v", err, tt.ok)
			}
			if kind != tt.wantKind {
				t.Fatalf("kind = %q, want %q", kind, tt.wantKind)
			}
		})
	}
}

func TestSniffer(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		chunks []string
		ok     bool
	}{
		{"UTF-8 テキスト", KindFile, []string{"こんにちは\n"}, true},
		{"チャンク境界で分かれた UTF-8", KindFile, []string{"\xe3\x81", "\x93\n"}, true},
		{"NUL を含む", KindFile, []string{"abc\x00def"}, false},
		{"不正な UTF-8", KindFile, []string{"\xff\xfe"}, false},
		{"途中で切れた UTF-8 で終わる", KindFile, []string{"abc\xe3\x81"}, false},
		{"ZIP シグネチャ", KindZip, []string{"PK\x03\x04rest"}, true},
		{"ZIP でない", KindZip, []string{"hello"}, false},
		{"gzip シグネチャ", KindTarGz, []string{"\x1f\x8b\x08"}, true},
		{"gzip でない", KindTarGz, []string{"PK\x03\x04"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSniffer(tt.kind)
			for _, c := range tt.chunks {
				_, _ = s.Write([]byte(c))
			}
			if err := s.verify(); (err == nil) != tt.ok {
				t.Fatalf("verify = %v, ok = %v", err, tt.ok)
			}
		})
	}
}

func TestSafeRel(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"src/app.py", filepath.FromSlash("src/app.py")},
		{"./src/app.py", filepath.FromSlash("src/app.py")},
		{"../evil.py", ""},
		{"src/../../evil.py", ""},
		{"/etc/passwd", ""},
		{"\\windows\\evil", ""},
		{"..\\evil.py", ""},
		{"C:/evil.py", ""},
		{"file:stream", ""},
		{"a\x00b", ""},
		{"src/a\nb.py", ""},
		{"src/a\rb.py", ""},
		{"src/a\tb.py", ""},
		{"src/a\x1b[31mb.py", ""},
		{"src/a\x7fb.py", ""},
		{"a\nb/app.py", ""},
		{"src/日本語 名前~.py", filepath.FromSlash("src/日本語 名前~.py")},
		{".", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := safeRel(tt.in); got != tt.want {
				t.Fatalf("safeRel(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func newIngester(t *testing.T) (*Ingester, *workspace.Workspace) {
	t.Helper()
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.CreateProject(context.Background(), store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	return NewIngester(st, ws), ws
}

type entry struct {
	name    string
	body    string
	symlink string // シンボリックリンクの指す先
	dir     bool
}

func makeTarGz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644}
		switch {
		case e.symlink != "":
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.symlink
		case e.dir:
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func makeZip(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		fh := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		body := e.body
		if e.symlink != "" {
			fh.SetMode(os.ModeSymlink | 0o777)
			body = e.symlink
		}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestIngestArchiveSafety(t *testing.T) {
	entries := []entry{
		{name: "src/", dir: true},
		{name: "src/app.py", body: "print(1)\n"},
		{name: "../escape.py", body: "evil"},
		{name: "/abs.py", body: "evil"},
		{name: "link-out", symlink: "/etc/passwd"},
		{name: "link-in", symlink: "src/app.py"},
		// 制御文字を含む名前は展開せず、飛ばした数に入れる（Issue #251）
		{name: "src/new\nline.py", body: "evil"},
		{name: "src/tab\t.py", body: "evil"},
		{name: "src/esc\x1b.py", body: "evil"},
	}
	tests := []struct {
		name string
		file string
		data []byte
	}{
		{"tar.gz", "repo.tar.gz", makeTarGz(t, entries)},
		{"zip", "repo.zip", makeZip(t, entries)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, ws := newIngester(t)
			u, err := in.Ingest(context.Background(), 1, tt.file, bytes.NewReader(tt.data))
			if err != nil {
				t.Fatal(err)
			}
			if u.FileCount != 1 || u.SkippedCount != 7 {
				t.Fatalf("files = %d, skipped = %d", u.FileCount, u.SkippedCount)
			}
			src := ws.UploadSourceDir(1, u.ID)
			names, err := os.ReadDir(filepath.Join(src, "src"))
			if err != nil {
				t.Fatal(err)
			}
			if len(names) != 1 || names[0].Name() != "app.py" {
				t.Fatalf("src の中身 = %v", names)
			}
			if _, err := os.Stat(filepath.Join(src, "src", "app.py")); err != nil {
				t.Fatal(err)
			}
			// 展開先の外にもリンクにも何も作らない
			for _, p := range []string{
				filepath.Join(filepath.Dir(src), "escape.py"),
				filepath.Join(src, "link-out"),
				filepath.Join(src, "link-in"),
			} {
				if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s が作られている", p)
				}
			}
			// 保存名はサーバーが生成したもの
			if strings.Contains(u.StoredName, "repo") {
				t.Fatalf("stored name = %q", u.StoredName)
			}
			if _, err := os.Stat(filepath.Join(ws.UploadsDir(1), u.StoredName)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIngestLimits(t *testing.T) {
	t.Run("ファイル数の上限", func(t *testing.T) {
		in, ws := newIngester(t)
		in.MaxExtractFiles = 2
		data := makeTarGz(t, []entry{{name: "a.py", body: "1"}, {name: "b.py", body: "2"}, {name: "c.py", body: "3"}})
		_, err := in.Ingest(context.Background(), 1, "r.tar.gz", bytes.NewReader(data))
		if !IsInvalid(err) {
			t.Fatalf("err = %v", err)
		}
		// 失敗したら何も残さない
		if m, _ := filepath.Glob(filepath.Join(ws.SourceDir(1), "*")); len(m) != 0 {
			t.Fatalf("source が残っている: %v", m)
		}
		if m, _ := filepath.Glob(filepath.Join(ws.TmpDir(1), "*")); len(m) != 0 {
			t.Fatalf("一時ファイルが残っている: %v", m)
		}
	})
	t.Run("展開後サイズの上限（申告ではなく実サイズ）", func(t *testing.T) {
		in, _ := newIngester(t)
		in.MaxExtractBytes = 10
		data := makeZip(t, []entry{{name: "big.txt", body: strings.Repeat("a", 1000)}})
		if _, err := in.Ingest(context.Background(), 1, "r.zip", bytes.NewReader(data)); !IsInvalid(err) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("アップロードサイズの上限", func(t *testing.T) {
		in, _ := newIngester(t)
		in.MaxUploadBytes = 5
		if _, err := in.Ingest(context.Background(), 1, "a.py", strings.NewReader("123456")); !IsInvalid(err) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestIngestSingleFileName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"app.py", "app.py"},
		{"C:\\Users\\me\\my app.py", "my_app.py"},
		{".env", ".env"},
		{"..py", "py.py"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			in, ws := newIngester(t)
			u, err := in.Ingest(context.Background(), 1, tt.in, strings.NewReader("x\n"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(ws.UploadSourceDir(1, u.ID), tt.want)); err != nil {
				t.Fatalf("want %s: %v", tt.want, err)
			}
		})
	}
}

// TestIngestZipBackslashSeparator は、パス区切りに "\" を書く ZIP
// （Windows PowerShell 5.1 の Compress-Archive が作る）を展開できることを確かめる（Issue #149）。
func TestIngestZipBackslashSeparator(t *testing.T) {
	in, ws := newIngester(t)
	data := makeZip(t, []entry{
		{name: `repo\dict\`, dir: true},
		{name: `repo\src\`, dir: true},
		{name: `repo\dict\standard\country.csv`, body: "code,name\n"},
		{name: `repo\src\app.py`, body: "print(1)\n"},
		// 区切りで終わる名前でも、シンボリックリンクはディレクトリとして扱わず飛ばす
		{name: `repo\link\`, symlink: "/etc/passwd"},
	})
	u, err := in.Ingest(context.Background(), 1, "repo.zip", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if u.FileCount != 2 || u.SkippedCount != 1 {
		t.Fatalf("files = %d, skipped = %d", u.FileCount, u.SkippedCount)
	}
	src := ws.UploadSourceDir(1, u.ID)
	for _, p := range []string{
		filepath.Join("repo", "dict", "standard", "country.csv"),
		filepath.Join("repo", "src", "app.py"),
	} {
		if _, err := os.Stat(filepath.Join(src, p)); err != nil {
			t.Fatal(err)
		}
	}
	// ディレクトリと同じ名前のファイルを作らない
	for _, p := range []string{filepath.Join("repo", "dict"), filepath.Join("repo", "src")} {
		fi, err := os.Stat(filepath.Join(src, p))
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s がディレクトリになっていない", p)
		}
	}
	if _, err := os.Lstat(filepath.Join(src, "repo", "link")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("repo/link が作られている: %v", err)
	}
}

// TestIngestNameConflict は、同じ名前をファイルとディレクトリの両方に使ったアーカイブを、
// 内部エラー（500）ではなく利用者に見せるエラー（400）で断ることを確かめる（Issue #149）。
func TestIngestNameConflict(t *testing.T) {
	entries := []entry{
		{name: "dict", body: "x\n"},
		{name: "dict/standard.csv", body: "code,name\n"},
	}
	tests := []struct {
		name, file string
		data       []byte
	}{
		{"zip", "repo.zip", makeZip(t, entries)},
		{"tar.gz", "repo.tar.gz", makeTarGz(t, entries)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, _ := newIngester(t)
			if _, err := in.Ingest(context.Background(), 1, tt.file, bytes.NewReader(tt.data)); !IsInvalid(err) {
				t.Fatalf("err = %v, 利用者に見せるエラーになっていない", err)
			}
		})
	}
}
