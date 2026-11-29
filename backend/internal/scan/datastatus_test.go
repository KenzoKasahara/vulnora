package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// imageRunner は docker image inspect の結果だけを返す。
type imageRunner struct {
	res   Result
	err   error
	args  []string
	calls int
}

func (r *imageRunner) Run(_ context.Context, _ string, args []string) (Result, error) {
	r.args = args
	r.calls++
	return r.res, r.err
}

func writeTrivyMeta(t *testing.T, cacheDir, sub, body string) {
	t.Helper()
	dir := filepath.Join(cacheDir, sub)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setIntelTime(t *testing.T, dir string, at time.Time) {
	t.Helper()
	for _, f := range []string{"epss.csv.gz", "kev.json"} {
		if err := os.Chtimes(filepath.Join(dir, f), at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// Issue #218: update-db で取得したデータの古さ（7日を超えたら古い）と、イメージの有無。
func TestDataStatus(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-StaleAfter + time.Hour)
	old := now.Add(-StaleAfter - time.Hour)
	meta := func(at time.Time) string { return `{"Version":2,"DownloadedAt":"` + at.Format(time.RFC3339Nano) + `"}` }

	tests := []struct {
		name       string
		setup      func(t *testing.T, ws *workspace.Workspace)
		runner     *imageRunner
		wantTrivy  string
		wantIntel  string
		wantImages string
		wantUpdate bool
	}{
		{
			name:       "何も取得していない",
			setup:      func(*testing.T, *workspace.Workspace) {},
			runner:     &imageRunner{res: Result{ExitCode: 1, Stderr: "Error: No such image: semgrep"}},
			wantTrivy:  DataMissing,
			wantIntel:  DataMissing,
			wantImages: ImagesMissing,
			wantUpdate: true,
		},
		{
			name: "取得して間もない",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(fresh))
				writeTrivyMeta(t, ws.TrivyCacheDir(), "java-db", meta(now.Add(-time.Hour)))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), fresh)
			},
			runner:     &imageRunner{},
			wantTrivy:  DataOK,
			wantIntel:  DataOK,
			wantImages: ImagesOK,
		},
		{
			name: "7日を超えた",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(old))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), old)
			},
			runner:     &imageRunner{},
			wantTrivy:  DataStale,
			wantIntel:  DataStale,
			wantImages: ImagesOK,
			wantUpdate: true,
		},
		{
			name: "Java DB だけ古いときは古い",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(fresh))
				writeTrivyMeta(t, ws.TrivyCacheDir(), "java-db", meta(old))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), fresh)
			},
			runner:     &imageRunner{},
			wantTrivy:  DataStale,
			wantIntel:  DataOK,
			wantImages: ImagesOK,
			wantUpdate: true,
		},
		{
			name: "metadata.json が壊れていたら取得していない扱い",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", `{"DownloadedAt":`)
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), fresh)
			},
			runner:     &imageRunner{},
			wantTrivy:  DataMissing,
			wantIntel:  DataOK,
			wantImages: ImagesOK,
			wantUpdate: true,
		},
		{
			name: "時計のずれを超えて未来の取得日時は、信用せず古い扱い",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(now.Add(clockSkew+time.Hour)))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), now.Add(time.Hour))
			},
			runner:     &imageRunner{},
			wantTrivy:  DataStale,
			wantIntel:  DataOK,
			wantImages: ImagesOK,
			wantUpdate: true,
		},
		{
			name: "Docker に問い合わせられないときは、それだけでは更新を促さない",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(fresh))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), fresh)
			},
			runner:     &imageRunner{err: errors.New("docker が無い")},
			wantTrivy:  DataOK,
			wantIntel:  DataOK,
			wantImages: ImagesUnknown,
		},
		{
			name: "Docker のほかのエラーも unknown",
			setup: func(t *testing.T, ws *workspace.Workspace) {
				writeTrivyMeta(t, ws.TrivyCacheDir(), "db", meta(fresh))
				writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
				setIntelTime(t, ws.IntelDir(), fresh)
			},
			runner:     &imageRunner{res: Result{ExitCode: 1, Stderr: "Cannot connect to the Docker daemon"}},
			wantTrivy:  DataOK,
			wantIntel:  DataOK,
			wantImages: ImagesUnknown,
		},
	}
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
			if err != nil {
				t.Fatal(err)
			}
			tt.setup(t, ws)
			sc := &Scanner{WS: ws, Runner: tt.runner, DockerPath: "docker", images: images}
			got := sc.DataStatus(t.Context(), now)
			if got.StaleAfterDays != 7 {
				t.Errorf("StaleAfterDays = %d", got.StaleAfterDays)
			}
			if got.TrivyDB.State != tt.wantTrivy || got.EPSS.State != tt.wantIntel || got.KEV.State != tt.wantIntel {
				t.Errorf("状態 = trivy %s, epss %s, kev %s; want %s, %s", got.TrivyDB.State, got.EPSS.State, got.KEV.State, tt.wantTrivy, tt.wantIntel)
			}
			if (got.TrivyDB.State == DataMissing) != (got.TrivyDB.FetchedAt == nil) {
				t.Errorf("取得日時 = %v（状態 %s）", got.TrivyDB.FetchedAt, got.TrivyDB.State)
			}
			if got.Images != tt.wantImages || got.NeedsUpdate != tt.wantUpdate {
				t.Errorf("images = %s, needsUpdate = %v; want %s, %v", got.Images, got.NeedsUpdate, tt.wantImages, tt.wantUpdate)
			}
			// 手元のイメージを見るだけで、取得（pull）はしない。update-db で取るイメージを全部確かめる。
			if len(tt.runner.args) < 2 || tt.runner.args[0] != "image" || tt.runner.args[1] != "inspect" {
				t.Fatalf("docker の引数 = %v", tt.runner.args)
			}
			for _, tool := range Tools() {
				if !slices.Contains(tt.runner.args, images[tool.Name]) {
					t.Errorf("%s のイメージを確かめていない", tool.Name)
				}
			}
			if !slices.Contains(tt.runner.args, images[ImageMarp]) {
				t.Error("Marp のイメージを確かめていない")
			}
		})
	}
}

// イメージの有無は使い回し、画面を開くたびに docker を起動しない。
func TestImagesStateCached(t *testing.T) {
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	r := &imageRunner{}
	sc := &Scanner{Runner: r, DockerPath: "docker", images: images}
	for range 3 {
		if got := sc.imagesState(t.Context()); got != ImagesOK {
			t.Fatalf("got %s", got)
		}
	}
	if r.calls != 1 {
		t.Fatalf("docker を %d 回起動した", r.calls)
	}
	sc.imageCache.at = time.Now().Add(-imageCacheTTL - time.Second)
	sc.imagesState(t.Context())
	if r.calls != 2 {
		t.Fatalf("期限が切れても問い合わせ直さない: %d 回", r.calls)
	}
}

// metadata.json がシンボリックリンクに差し替えられていたら、リンク先を読まずに取得していない扱いにする。
func TestTrivyDBFetchedAtSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "other.json")
	if err := os.WriteFile(target, []byte(`{"DownloadedAt":"2026-11-21T07:47:38Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "db", "metadata.json")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	if got := TrivyDBFetchedAt(dir); got != nil {
		t.Fatalf("リンク先を読んだ: %v", got)
	}
}

// Trivy の DB の取得日時は、DownloadedAt を UTC で返す。
func TestTrivyDBFetchedAt(t *testing.T) {
	dir := t.TempDir()
	if got := TrivyDBFetchedAt(dir); got != nil {
		t.Fatalf("DB が無いのに %v", got)
	}
	writeTrivyMeta(t, dir, "db", `{"Version":2,"UpdatedAt":"2026-11-21T01:10:48Z","DownloadedAt":"2026-11-21T16:47:38+09:00"}`)
	got := TrivyDBFetchedAt(dir)
	if want := time.Date(2026, 11, 21, 7, 47, 38, 0, time.UTC); got == nil || !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("got %v, want %v", got, want)
	}
}
