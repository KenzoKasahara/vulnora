package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// SPDX への変換用コンテナ内のマウント先とファイル名（Issue #126）。
const (
	mountSPDXIn = "/in" // 変換元の CycloneDX（読み取り専用）
	spdxOutFile = "sbom.spdx.json"
)

// maxSBOMBytes は、変換元と変換後の SBOM の大きさの上限。テストで小さくできるよう、変数にしている。
var maxSBOMBytes int64 = 200 << 20

// SPDXLimits は SPDX への変換用コンテナのリソース上限。変換は数秒で終わる。
var SPDXLimits = Limits{CPUs: "1", Memory: "1g", PIDs: 256, Timeout: 2 * time.Minute}

// ErrSPDXImageMissing は Trivy のイメージが無いことを表す。
var ErrSPDXImageMissing = errors.New("SPDX への変換に使うイメージがありません。`vulnora update-db` を実行してください")

// ErrSPDXFailed は SPDX に変換できなかったことを表す。
var ErrSPDXFailed = errors.New("SPDX に変換できませんでした")

// SPDXArgs は、スキャンが残した SBOM（CycloneDX）を SPDX（JSON）に変換する docker create の引数を組み立てる。
//
// スキャンと同じ隔離にする（DockerArgs を参照）。スキャン対象と脆弱性 DB はマウントしない（変換に要らない）。
// Trivy 側でも次を明示する:
//   - --scanners "": 脆弱性やライセンスの照合をしない（形式を変えるだけ。照合はスキャンで済んでいる）
//   - --offline-scan、--skip-db-update、--skip-java-db-update、--skip-version-check、--disable-telemetry: 通信しない
func SPDXArgs(image string, m Mounts, l Limits, user string) ([]string, error) {
	in, err := m.mount(m.Source, mountSPDXIn, true)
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
		"--tmpfs", "/tmp:rw,size=256m",
		"--workdir", "/tmp",
		"--env", "HOME=/tmp",
		"--mount", in,
		"--mount", out,
		"--entrypoint", "trivy",
		image,
		"sbom",
		"--cache-dir", "/tmp/cache",
		"--skip-db-update", "--skip-java-db-update",
		"--offline-scan", "--skip-version-check", "--disable-telemetry",
		"--scanners", "",
		"--format", "spdx-json", "--output", mountOut + "/" + spdxOutFile,
		"--quiet",
		mountSPDXIn + "/" + SBOMFile,
	}, nil
}

// ConvertSBOMToSPDX は、スキャンが残した SBOM（CycloneDX）を SPDX（JSON）に変換して返す（Issue #126）。同時に動かす変換は1つ。
// 保存してある SBOM は書き換えない。変換元を写した一時ディレクトリはプロジェクトの中に作り、終わったら消す。
func (s *Scanner) ConvertSBOMToSPDX(ctx context.Context, projectID, runID int64) ([]byte, error) {
	s.spdxMu.Lock()
	defer s.spdxMu.Unlock()

	src, err := s.ReadSBOM(projectID, runID)
	if err != nil {
		return nil, err
	}
	tmp := s.WS.TmpDir(projectID)
	if err := os.MkdirAll(tmp, workspace.DirPerm); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(tmp, "spdx-")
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
	if err := os.WriteFile(filepath.Join(inDir, SBOMFile), src, workspace.FilePerm); err != nil {
		return nil, err
	}

	args, err := SPDXArgs(s.images[sbomMatchTool().Name], Mounts{Source: inDir, Out: outDir, Volume: s.DataVolume, DataDir: s.WS.Root}, SPDXLimits, ContainerUser())
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, SPDXLimits.Timeout)
	defer cancel()
	res, err := RunContainer(cctx, s.Runner, s.DockerPath, args)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSPDXFailed, err)
	}
	switch res.ExitCode {
	case 0:
	case 125:
		// docker create や start の失敗。イメージが無い場合が多い。
		return nil, ErrSPDXImageMissing
	default:
		return nil, fmt.Errorf("%w: 終了コード %d", ErrSPDXFailed, res.ExitCode)
	}

	// 変換の出力は readLimited で直接読む。readRegular は無いときに ErrSBOMNotFound を返し、
	// 変換の失敗が「SBOM がありません」に見えるため（Issue #181）。
	data, err := readLimited(filepath.Join(outDir, spdxOutFile), maxSBOMBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSPDXFailed, err)
	}
	var doc struct {
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || !strings.HasPrefix(doc.SPDXVersion, "SPDX-") {
		return nil, fmt.Errorf("%w: 出力が SPDX ではない", ErrSPDXFailed)
	}
	return data, nil
}

// ReadSBOM は、スキャンが残した SBOM（CycloneDX）を読む。無い、または通常のファイルでなければ ErrSBOMNotFound。
func (s *Scanner) ReadSBOM(projectID, runID int64) ([]byte, error) {
	return readRegular(s.SBOMPath(projectID, runID))
}

// ErrSBOMNotFound は、SBOM のファイルが無い（または通常のファイルでない）ことを表す。
var ErrSBOMNotFound = errors.New("SBOM がありません")

// readRegular は、SBOM を maxSBOMBytes までだけ読む（readLimited。Issue #163）。
// 無い、または通常のファイルでなければ ErrSBOMNotFound、上限を超えるものは errFileTooLarge。
func readRegular(path string) ([]byte, error) {
	data, err := readLimited(path, maxSBOMBytes)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotRegular) {
		return nil, ErrSBOMNotFound
	}
	return data, err
}
