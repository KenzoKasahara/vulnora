package scan

import (
	"encoding/json"
	"os"
	"testing"
)

// TestDumpDockerArgs は、アプリがスキャンと update-db で使う docker の引数を JSON に書き出す。
// 外部通信の検証（spikes/T-006）が、アプリと同じ指定でツールを動かすために使う。
// 環境変数 VULNORA_DUMP_DOCKER_ARGS に出力先のパスを指定したときだけ動く。
// パスは @SRC@ などの目印にしておき、検証側で置き換える。
func TestDumpDockerArgs(t *testing.T) {
	path := os.Getenv("VULNORA_DUMP_DOCKER_ARGS")
	if path == "" {
		t.Skip("VULNORA_DUMP_DOCKER_ARGS が未指定")
	}
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	out := struct {
		Scan   map[string][]string `json:"scan"`
		Update [][]string          `json:"update"`
	}{Scan: map[string][]string{}}
	for _, tool := range Tools() {
		m := Mounts{Source: "@SRC@", Out: "@OUT@", Rules: "@RULES@", Cache: "@CACHE@"}
		args, err := DockerArgs(tool, images[tool.Name], m, DefaultLimits, "@USER@")
		if err != nil {
			t.Fatal(err)
		}
		out.Scan[tool.Name] = args
	}
	// SCA の1段階目（SBOM の作成。Issue #76）。出力先は trivy と同じにして、2段階目が SBOM を読めるようにする。
	sbomArgs, err := DockerArgs(SBOMTool(), images["trivy"], Mounts{Source: "@SRC@", Out: "@OUT@", Rules: "@RULES@", Cache: "@CACHE@"}, DefaultLimits, "@USER@")
	if err != nil {
		t.Fatal(err)
	}
	out.Scan["trivy-sbom"] = sbomArgs
	if out.Update, err = UpdateArgs(images, Mounts{Cache: "@CACHE@"}, "@USER@"); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: 検証用に開発者が環境変数で指定する出力先
		t.Fatal(err)
	}
}
