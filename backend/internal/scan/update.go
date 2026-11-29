package scan

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// UpdateAll は update-db の中身。スキャンツールと Marp CLI のイメージ、Trivy の脆弱性 DB、EPSS と KEV を取得する（外部通信あり）。
// 呼ぶのは CLI の update-db だけ（Issue #244。画面からは実行しない）。取得先と取得するものは固定で、利用者の入力では変わらない。
// 片方が失敗しても、もう片方は取得する。EPSS と KEV は Docker が無くても取得できる。
func UpdateAll(ctx context.Context, ws *workspace.Workspace, dockerPath, dataVolume string, r Runner, w io.Writer) (dockerErr, intelErr error) {
	dockerErr = Update(ctx, ws, dockerPath, dataVolume, r, w)
	// EPSS と KEV は公開データをダウンロードするだけで、検出結果や CVE 番号は送らない（Issue #52）。
	intelErr = intel.NewFetcher().Fetch(ctx, ws.IntelDir(), w)
	return dockerErr, intelErr
}

// stagingDir は DB のダウンロード途中のファイルを置く、キャッシュ配下のディレクトリ。
const stagingDir = ".staging"

// UpdateArgs は update-db で実行する docker コマンドを順に返す。
//
// 外部通信をするのはこの操作だけで、利用者が明示的に実行したときに限る（要件定義書 v3「運用体制」、CLAUDE.md「制約事項」の外部通信の許可リスト）。
//   - スキャンツールと、レポートの PDF 変換に使う Marp CLI のイメージを digest 指定で取得する
//   - Trivy の脆弱性DB と Java DB を取得する。このコンテナにはスキャン対象をマウントしない
func UpdateArgs(images map[string]string, m Mounts, user string) ([][]string, error) {
	var cmds [][]string
	for _, t := range Tools() {
		cmds = append(cmds, []string{"pull", images[t.Name]})
	}
	cmds = append(cmds, []string{"pull", images[ImageMarp]})
	cache, err := m.mount(m.Cache, mountCache, false)
	if err != nil {
		return nil, err
	}
	base := []string{
		"create",
		"--label", containerLabel,
		"--pull", "never",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", user,
		"--tmpfs", "/tmp:rw,size=1g",
		"--workdir", "/tmp",
		"--env", "HOME=/tmp",
		// Java DB は 1GB 近くあり /tmp の tmpfs に収まらないため、ダウンロード途中のファイルはキャッシュ側に置く。
		"--env", "TMPDIR=" + mountCache + "/" + stagingDir,
		"--mount", cache,
		"--entrypoint", "trivy",
		images["trivy"],
		"image", "--cache-dir", mountCache, "--skip-version-check", "--disable-telemetry", "--quiet",
	}
	cmds = append(cmds,
		append(append([]string{}, base...), "--download-db-only"),
		append(append([]string{}, base...), "--download-java-db-only"),
	)
	return cmds, nil
}

// Update はイメージと脆弱性DBを更新する。進み具合を w に書く。dataVolume は Scanner.DataVolume と同じ。
func Update(ctx context.Context, ws *workspace.Workspace, dockerPath, dataVolume string, r Runner, w io.Writer) error {
	images, err := Images()
	if err != nil {
		return err
	}
	staging := filepath.Join(ws.TrivyCacheDir(), stagingDir)
	if err := os.MkdirAll(staging, workspace.DirPerm); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	cmds, err := UpdateArgs(images, Mounts{Cache: ws.TrivyCacheDir(), Volume: dataVolume, DataDir: ws.Root}, ContainerUser())
	if err != nil {
		return err
	}
	for _, args := range cmds {
		fmt.Fprintf(w, "> docker %s\n", summarize(args))
		cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		var res Result
		if args[0] == "create" {
			res, err = RunContainer(cctx, r, dockerPath, args)
		} else {
			res, err = r.Run(cctx, dockerPath, args)
		}
		cancel()
		if err != nil {
			return fmt.Errorf("docker %s: %w", args[0], err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("docker %s: 終了コード %d\n%s", args[0], res.ExitCode, res.Stderr)
		}
	}
	fmt.Fprintln(w, "更新しました")
	return nil
}

func summarize(args []string) string {
	if args[0] == "pull" {
		return "pull " + args[1]
	}
	return "run trivy " + args[len(args)-1]
}
