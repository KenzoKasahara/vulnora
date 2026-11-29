package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// ImageMarp は images.json での Marp CLI の名前。スキャンツールではなく、レポートを PDF に変換する（Issue #40）。
const ImageMarp = "marp"

// PDF 変換用コンテナ内のマウント先とファイル名。
const (
	mountPDFIn = "/in" // 変換元の Markdown（読み取り専用）
	pdfInFile  = "report.md"
	pdfOutFile = "report.pdf"
)

// maxPDFBytes は読み込む PDF の上限。
const maxPDFBytes int64 = 200 << 20

// PDFLimits は PDF 変換用コンテナのリソース上限。変換は数秒から数十秒で終わる。
var PDFLimits = Limits{CPUs: "2", Memory: "2g", PIDs: 512, Timeout: 5 * time.Minute}

// ErrPDFImageMissing は Marp CLI のイメージが無いことを表す。
var ErrPDFImageMissing = errors.New("PDF の変換に使うイメージがありません。`vulnora update-db` を実行してください")

// ErrPDFFailed は PDF に変換できなかったことを表す。
var ErrPDFFailed = errors.New("PDF に変換できませんでした")

// PDFArgs は Markdown（Marp 形式）を PDF に変換する docker create の引数を組み立てる。
//
// スキャンと同じ隔離にする（DockerArgs を参照）。レポートには取り込んだコード由来の文字列が含まれるため、
// 変換中に外部へ出ていかないことを --network none で保証する。Marp 側でも次を明示する:
//   - --html=false: Markdown 内の HTML を無効にする
//   - --no-config-file: 設定ファイルを読まない
//   - --allow-local-files は付けない: ローカルファイルを読み込ませない
func PDFArgs(image string, m Mounts, l Limits, user string) ([]string, error) {
	in, err := m.mount(m.Source, mountPDFIn, true)
	if err != nil {
		return nil, err
	}
	out, err := m.mount(m.Out, mountOut, false)
	if err != nil {
		return nil, err
	}
	return []string{
		"create",
		"--label", containerLabel,
		"--pull", "never",
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", user,
		"--cpus", l.CPUs,
		"--memory", l.Memory,
		"--pids-limit", strconv.Itoa(l.PIDs),
		"--tmpfs", "/tmp:rw,size=1g",
		"--workdir", "/tmp",
		"--env", "HOME=/tmp",
		"--mount", in,
		"--mount", out,
		// イメージ既定のエントリポイント（root から marp ユーザーへ切り替えるスクリプト）は使わず、Marp CLI を直接起動する。
		"--entrypoint", "node",
		image,
		"/home/marp/.cli/marp-cli.js",
		"--pdf", "--html=false", "--no-config-file", "--no-stdin",
		"-o", mountOut + "/" + pdfOutFile,
		mountPDFIn + "/" + pdfInFile,
	}, nil
}

// RenderPDF は Marp 形式の Markdown を PDF に変換して返す。同時に動かす変換は1つ。
//
// 変換元と出力はプロジェクトの一時ディレクトリに置き、終わったら消す（OS の共有一時ディレクトリは使わない）。
// コンテナのログは DB やアプリのログに出さない。
func (s *Scanner) RenderPDF(ctx context.Context, projectID int64, markdown []byte) ([]byte, error) {
	s.pdfMu.Lock()
	defer s.pdfMu.Unlock()

	tmp := s.WS.TmpDir(projectID)
	if err := os.MkdirAll(tmp, workspace.DirPerm); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(tmp, "report-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	inDir, outDir := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	for _, d := range []string{inDir, outDir} {
		if err := os.Mkdir(d, workspace.DirPerm); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(inDir, pdfInFile), markdown, workspace.FilePerm); err != nil {
		return nil, err
	}

	args, err := PDFArgs(s.images[ImageMarp], Mounts{Source: inDir, Out: outDir, Volume: s.DataVolume, DataDir: s.WS.Root}, PDFLimits, ContainerUser())
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, PDFLimits.Timeout)
	defer cancel()
	res, err := RunContainer(cctx, s.Runner, s.DockerPath, args)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPDFFailed, err)
	}
	switch res.ExitCode {
	case 0:
	case 125:
		// docker create や start の失敗。イメージが無い場合が多い。
		return nil, ErrPDFImageMissing
	default:
		return nil, fmt.Errorf("%w: 終了コード %d", ErrPDFFailed, res.ExitCode)
	}

	// 通常のファイルで、上限までのものだけを読む（Issue #163）。
	data, err := readLimited(filepath.Join(outDir, pdfOutFile), maxPDFBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: 出力ファイルが無い、または大きすぎる", ErrPDFFailed)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, fmt.Errorf("%w: 出力が PDF ではない", ErrPDFFailed)
	}
	return data, nil
}
