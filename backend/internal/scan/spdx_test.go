package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// Issue #126: SPDX への変換はスキャンと同じ隔離で動かし、スキャン対象と脆弱性 DB をマウントせず、照合もしない。
func TestSPDXArgsIsolation(t *testing.T) {
	m := Mounts{Source: "/data/p/tmp/s/in", Out: "/data/p/tmp/s/out"}
	args, err := SPDXArgs("img@sha256:x", m, SPDXLimits, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--pull never", "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--user 1000:1000", "--cpus 1", "--memory 1g", "--pids-limit 256",
		"type=bind,source=/data/p/tmp/s/in,target=/in,readonly",
		"type=bind,source=/data/p/tmp/s/out,target=/out ",
		"--entrypoint trivy img@sha256:x sbom",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry",
		"--format spdx-json --output /out/sbom.spdx.json",
		"/in/" + SBOMFile,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q が無い: %s", want, joined)
		}
	}
	// 照合はしない（--scanners に空の値を渡す）
	if i := slices.Index(args, "--scanners"); i < 0 || args[i+1] != "" {
		t.Errorf("--scanners が空でない: %s", joined)
	}
	for _, ng := range []string{"target=/src", "target=/cache", "--privileged", "--server"} {
		if strings.Contains(joined, ng) {
			t.Errorf("%q を含む: %s", ng, joined)
		}
	}
	root := filepath.FromSlash("/data")
	if _, err := SPDXArgs("img", Mounts{Source: filepath.FromSlash("/etc"), Out: filepath.Join(root, "o"), Volume: "vulnora-data", DataDir: root}, SPDXLimits, "65532:65532"); err == nil {
		t.Fatal("データ保存先の外のパスをマウントできてしまう")
	}
}

// 変換が出力を書かなかったときは、変換の失敗として返す。「SBOM がありません」にしない（Issue #181）。
func TestConvertSBOMToSPDXMissingOutput(t *testing.T) {
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	// 模擬のコンテナは終了コード 0 で終わり、出力を書かない。
	sc := &Scanner{WS: ws, Runner: &fakeRunner{}, DockerPath: "docker", images: images}
	src := sc.SBOMPath(1, 1)
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte(`{"bomFormat":"CycloneDX"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = sc.ConvertSBOMToSPDX(context.Background(), 1, 1)
	if !errors.Is(err, ErrSPDXFailed) || errors.Is(err, ErrSBOMNotFound) {
		t.Fatalf("err = %v", err)
	}
}
