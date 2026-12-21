package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Limits はコンテナのリソース上限。
type Limits struct {
	CPUs    string
	Memory  string
	PIDs    int
	Timeout time.Duration
}

// DefaultLimits は基準機（4コア、メモリ16GB）で他の作業を妨げない程度の上限。
var DefaultLimits = Limits{CPUs: "2", Memory: "4g", PIDs: 1024, Timeout: 30 * time.Minute}

// Mounts はコンテナにマウントするパス（アプリから見たパス）。
type Mounts struct {
	Source string
	Out    string
	Rules  string
	Cache  string // NeedsCache のツールだけ使う

	// Volume が空でなければ、パスをバインドマウントせず、名前付きボリュームの一部（volume-subpath）としてマウントする。
	// アプリ自身がコンテナで動くとき、スキャン用コンテナはホストの Docker が起動するため、
	// アプリのコンテナ内のパスはホストから見えない。データ保存先のボリュームを共有して受け渡す。
	Volume  string
	DataDir string // Volume のルートにあたる、アプリから見たパス
}

// mount は --mount の値を組み立てる。
func (m Mounts) mount(path, target string, readonly bool) (string, error) {
	var s string
	if m.Volume == "" {
		s = "type=bind,source=" + path + ",target=" + target
	} else {
		rel, err := filepath.Rel(m.DataDir, path)
		if err != nil || !filepath.IsLocal(rel) {
			return "", fmt.Errorf("データ保存先の外のパスはマウントしない: %s", path)
		}
		// volume-nocopy: イメージ側の内容をボリュームへ書き込ませない
		s = "type=volume,source=" + m.Volume + ",target=" + target + ",volume-subpath=" + filepath.ToSlash(rel) + ",volume-nocopy"
	}
	if readonly {
		s += ",readonly"
	}
	return s, nil
}

// DockerArgs は docker create の引数を組み立てる。
//
// 隔離の要点（要件定義書 v3「コンテナを使わない箇所」、CLAUDE.md「制約事項」）:
//   - --network none: スキャン中は外部通信をしない
//   - --pull never: イメージの取得は update-db の明示操作でだけ行う
//   - 読み取り専用のルートファイルシステム、全 capability の削除、非rootユーザー
//   - スキャン対象は読み取り専用でマウントする
func DockerArgs(t Tool, image string, m Mounts, l Limits, user string) ([]string, error) {
	args := []string{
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
	}
	mounts := []struct {
		path, target string
		ro           bool
	}{
		{m.Out, mountOut, false},
		{m.Rules, mountRules, true},
	}
	if !t.NoSource {
		mounts = append(mounts, struct {
			path, target string
			ro           bool
		}{m.Source, mountSource, true})
	}
	if t.NeedsCache {
		mounts = append(mounts, struct {
			path, target string
			ro           bool
		}{m.Cache, mountCache, false})
	}
	for _, x := range mounts {
		v, err := m.mount(x.path, x.target, x.ro)
		if err != nil {
			return nil, err
		}
		args = append(args, "--mount", v)
	}
	for _, e := range t.Env {
		args = append(args, "--env", e)
	}
	args = append(args, "--entrypoint", t.Entrypoint, image)
	return append(args, t.Args...), nil
}

// containerLabel は本アプリが作ったコンテナの目印。
const containerLabel = "io.github.kenzokasahara.vulnora=scan"

// ContainerUser はコンテナを動かすユーザーを返す。
// Linux（アプリをコンテナで動かす場合を含む）ではアプリと同じユーザーにし、本人だけが書ける出力先に書けるようにする。
// Windows と macOS の Docker Desktop はバインドマウントの所有者を問わないため、固定の非rootユーザーを使う。
func ContainerUser() string {
	uid, gid := os.Getuid(), os.Getgid()
	if uid > 0 && gid >= 0 {
		return strconv.Itoa(uid) + ":" + strconv.Itoa(gid)
	}
	return "65532:65532"
}

// Result はコマンドの結果。
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// Runner は外部コマンドを実行する。テストで差し替えられるようにインターフェースにする。
type Runner interface {
	Run(ctx context.Context, name string, args []string) (Result, error)
}

// ExecRunner は exec.CommandContext で実行する。シェルは経由しない。
// 環境変数は、docker CLI が動くのに要るものだけを渡す（allowedEnv。Issue #446）。
type ExecRunner struct{}

// Run はコマンドを実行する。終了コードが0以外でも error は返さず、起動できなかった場合だけ返す。
func (ExecRunner) Run(ctx context.Context, name string, args []string) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: name は設定ファイルの dockerPath、引数はアプリが組み立てた配列で、シェルを経由しない
	cmd.Env = allowedEnv(os.Environ(), runtime.GOOS)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, max: 64 << 10}
	cmd.Stderr = &limitedWriter{buf: &stderr, max: 64 << 10}
	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return res, nil
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitCode()
		if ctx.Err() != nil {
			return res, fmt.Errorf("タイムアウトまたはキャンセル: %w", ctx.Err())
		}
		return res, nil
	default:
		return res, err
	}
}

// pollInterval はコンテナの終了を確かめる間隔。
var pollInterval = 2 * time.Second

// RunContainer は create の引数でコンテナを作り、起動して終了を待ち、削除する。
//
// docker run で接続を張ったまま待つと、ソケットプロキシのタイムアウト（無通信10分）で切られる。
// 終了は短い inspect の繰り返しで確かめる。タイムアウトやキャンセルのときはコンテナを強制削除して止める。
// 戻り値の Stderr にはコンテナのログ（標準出力と標準エラー）が入る。対象コードの断片を含みうるため、
// 呼び出し側は DB やアプリのログに出さないこと。
func RunContainer(ctx context.Context, r Runner, docker string, createArgs []string) (Result, error) {
	res, err := r.Run(ctx, docker, createArgs)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return Result{ExitCode: 125, Stderr: res.Stderr}, nil
	}
	id := strings.TrimSpace(res.Stdout)
	if id == "" || strings.ContainsAny(id, " \n\t") {
		return Result{ExitCode: 125, Stderr: "docker create がコンテナIDを返しませんでした"}, nil
	}
	defer func() {
		// ctx が終わっていても削除するため、別のコンテキストを使う。
		rmCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = r.Run(rmCtx, docker, []string{"rm", "--force", id})
	}()

	if res, err := r.Run(ctx, docker, []string{"start", id}); err != nil {
		return res, err
	} else if res.ExitCode != 0 {
		return Result{ExitCode: 125, Stderr: res.Stderr}, nil
	}

	for {
		ir, err := r.Run(ctx, docker, []string{"inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", id})
		if err != nil {
			return ir, err
		}
		status, code, ok := parseState(ir.Stdout)
		if ir.ExitCode != 0 || !ok {
			return Result{ExitCode: 125, Stderr: ir.Stderr}, nil
		}
		if status == "exited" || status == "dead" {
			logs, _ := r.Run(ctx, docker, []string{"logs", id})
			return Result{ExitCode: code, Stderr: logs.Stdout + logs.Stderr}, nil
		}
		select {
		case <-ctx.Done():
			return Result{}, fmt.Errorf("タイムアウトまたはキャンセル: %w", ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

func parseState(s string) (status string, code int, ok bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return "", 0, false
	}
	code, err := strconv.Atoi(f[1])
	if err != nil {
		return "", 0, false
	}
	return f[0], code, true
}

// limitedWriter は出力を上限まで保持する。ツールが大量に出力してもメモリを使い切らない。
type limitedWriter struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}
