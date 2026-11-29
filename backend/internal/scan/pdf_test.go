package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #40: PDF の変換はスキャンと同じ隔離で動かし、Markdown 内の HTML とローカルファイルの読み込みを許さない。
func TestPDFArgsIsolation(t *testing.T) {
	m := Mounts{Source: "/data/p/tmp/r/in", Out: "/data/p/tmp/r/out"}
	args, err := PDFArgs("img@sha256:x", m, PDFLimits, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--pull never", "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--user 1000:1000", "--cpus 2", "--memory 2g", "--pids-limit 512",
		"type=bind,source=/data/p/tmp/r/in,target=/in,readonly",
		"type=bind,source=/data/p/tmp/r/out,target=/out ",
		"--entrypoint node img@sha256:x /home/marp/.cli/marp-cli.js",
		"--pdf", "--html=false", "--no-config-file", "--no-stdin",
		"-o /out/report.pdf /in/report.md",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q が無い: %s", want, joined)
		}
	}
	for _, ng := range []string{"--allow-local-files", "--html ", "--privileged", "target=/src", "--server", "--watch"} {
		if strings.Contains(joined, ng) {
			t.Errorf("%q を含む: %s", ng, joined)
		}
	}
}

func TestPDFArgsVolume(t *testing.T) {
	root := filepath.FromSlash("/data")
	in, out := filepath.Join(root, "projects", "1", "tmp", "r", "in"), filepath.Join(root, "projects", "1", "tmp", "r", "out")
	args, err := PDFArgs("img", Mounts{Source: in, Out: out, Volume: "vulnora-data", DataDir: root}, PDFLimits, "65532:65532")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"type=volume,source=vulnora-data,target=/in,volume-subpath=projects/1/tmp/r/in,volume-nocopy,readonly",
		"type=volume,source=vulnora-data,target=/out,volume-subpath=projects/1/tmp/r/out,volume-nocopy ",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q が無い: %s", want, joined)
		}
	}
	outside := filepath.FromSlash("/etc")
	if _, err := PDFArgs("img", Mounts{Source: outside, Out: out, Volume: "vulnora-data", DataDir: root}, PDFLimits, "65532:65532"); err == nil {
		t.Fatal("データ保存先の外のパスをマウントできてしまう")
	}
}

func TestUpdateArgsPullsMarp(t *testing.T) {
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(images[ImageMarp], "marp-cli:") || !strings.Contains(images[ImageMarp], "@sha256:") {
		t.Fatalf("Marp CLI のイメージが digest で固定されていない: %q", images[ImageMarp])
	}
	cmds, err := UpdateArgs(images, Mounts{Cache: "/data/cache"}, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(cmds, func(c []string) bool { return c[0] == "pull" && c[1] == images[ImageMarp] }) {
		t.Fatal("update-db が Marp CLI のイメージを取得しない")
	}
}

// pdfRunner は docker CLI の代わりをする。create で /out にマウントされたディレクトリへ出力を書く。
type pdfRunner struct {
	output  []byte // nil なら出力ファイルを書かない
	exit    int
	created [][]string
	gotIn   []byte
	removed int
}

func (f *pdfRunner) Run(_ context.Context, _ string, args []string) (Result, error) {
	switch args[0] {
	case "create":
		f.created = append(f.created, args)
		if f.exit == 125 {
			return Result{ExitCode: 1, Stderr: "No such image"}, nil
		}
		for _, a := range args {
			if dir, ok := strings.CutSuffix(strings.TrimPrefix(a, "type=bind,source="), ",target=/in,readonly"); ok {
				f.gotIn, _ = os.ReadFile(filepath.Join(dir, pdfInFile)) //nolint:gosec // G304: テストの一時ディレクトリ
			}
			if dir, ok := strings.CutSuffix(strings.TrimPrefix(a, "type=bind,source="), ",target=/out"); ok && f.output != nil {
				_ = os.WriteFile(filepath.Join(dir, pdfOutFile), f.output, 0o600)
			}
		}
		return Result{Stdout: "c1\n"}, nil
	case "inspect":
		return Result{Stdout: "exited " + map[bool]string{true: "0", false: "1"}[f.exit == 0] + "\n"}, nil
	case "rm":
		f.removed++
	}
	return Result{}, nil
}

func TestRenderPDF(t *testing.T) {
	old := pollInterval
	pollInterval = 0
	defer func() { pollInterval = old }()

	tests := []struct {
		name    string
		output  []byte
		exit    int
		wantErr error
	}{
		{"成功", []byte("%PDF-1.7\nbody"), 0, nil},
		{"イメージが無い", nil, 125, ErrPDFImageMissing},
		{"変換に失敗", nil, 1, ErrPDFFailed},
		{"出力ファイルが無い", nil, 0, ErrPDFFailed},
		{"出力が PDF ではない", []byte("<html>"), 0, ErrPDFFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &pdfRunner{output: tt.output, exit: tt.exit}
			sc, _, ws := newScanner(t, r)
			got, err := sc.RenderPDF(context.Background(), 1, []byte("---\nmarp: true\n---\n# t\n"))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil {
				if string(got) != string(tt.output) {
					t.Fatalf("got = %q", got)
				}
				if !strings.HasPrefix(string(r.gotIn), "---\nmarp: true") {
					t.Fatalf("変換元が渡っていない: %q", r.gotIn)
				}
			}
			if len(r.created) != 1 || !slices.Contains(r.created[0], sc.images[ImageMarp]) {
				t.Fatalf("Marp CLI のイメージで作っていない: %v", r.created)
			}
			if tt.exit != 125 && r.removed != 1 {
				t.Fatalf("コンテナを削除していない: %d", r.removed)
			}
			// 一時ファイルを残さない。
			entries, err := os.ReadDir(ws.TmpDir(1))
			if err != nil || len(entries) != 0 {
				t.Fatalf("一時ディレクトリに残っている: %v, err = %v", entries, err)
			}
		})
	}
}
