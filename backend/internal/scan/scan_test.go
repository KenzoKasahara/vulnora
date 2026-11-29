package scan

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

func TestPriority(t *testing.T) {
	tests := []struct {
		category, severity string
		want               int
	}{
		{CategorySAST, SevCritical, 0},
		{CategorySecrets, SevLow, 0},
		{CategorySecrets, SevHigh, 0},
		{CategorySCA, SevHigh, 1},
		{CategoryIaC, SevMedium, 2},
		{CategorySAST, SevLow, 3},
		{CategorySCA, SevUnknown, 3},
		{CategorySAST, SevInfo, 3},
	}
	for _, tt := range tests {
		if got := Priority(tt.category, tt.severity); got != tt.want {
			t.Errorf("Priority(%s, %s) = %d, want %d", tt.category, tt.severity, got, tt.want)
		}
	}
}

// パーサーが Secret や Match を取り込まないことを確かめるための目印。実在の認証情報の形式にはしない。
const fakeSecret = "vulnora-test-marker-not-a-secret" //nolint:gosec // G101: 秘密情報ではないテスト用の目印

func TestParse(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		data  string
		check func(t *testing.T, fs []store.Finding)
	}{
		{
			name: "semgrep",
			tool: "semgrep",
			data: `{"results":[{"check_id":"rules.semgrep.python-eval-exec","path":"/src/u1/app.py","start":{"line":3},"end":{"line":3},
				"extra":{"message":"eval","severity":"ERROR","lines":"eval(user_input)","metadata":{"title":"eval / exec の使用"}}}],"errors":[]}`,
			check: func(t *testing.T, fs []store.Finding) {
				f := fs[0]
				if f.Category != CategorySAST || f.Severity != SevHigh || f.Priority != 1 || f.FilePath != "u1/app.py" || *f.StartLine != 3 || f.Title != "eval / exec の使用" {
					t.Fatalf("%+v", f)
				}
				if strings.Contains(f.Message+f.Title, "user_input") {
					t.Fatal("コード断片を取り込んでいる")
				}
			},
		},
		{
			name: "trivy",
			tool: "trivy",
			data: `{"Results":[{"Target":"u1/package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"lodash",
				"InstalledVersion":"4.17.0","FixedVersion":"4.17.21","Severity":"CRITICAL","Title":"Prototype pollution","PrimaryURL":"javascript:alert(1)"}]},
				{"Target":"u1/go.sum"}]}`,
			check: func(t *testing.T, fs []store.Finding) {
				f := fs[0]
				if len(fs) != 1 || f.Priority != 0 || f.CVEID != "CVE-2099-0001" || f.FixedVersion != "4.17.21" || f.PackageName != "lodash" {
					t.Fatalf("%+v", fs)
				}
				if f.ReferenceURL != "" {
					t.Fatalf("http(s) 以外の URL を残している: %q", f.ReferenceURL)
				}
			},
		},
		{
			name: "gitleaks はシークレットの値を取り込まない",
			tool: "gitleaks",
			data: `[{"RuleID":"aws-access-token","Description":"AWS Access Key","File":"/src/u1/.env","StartLine":2,"EndLine":2,
				"Secret":"` + fakeSecret + `","Match":"AWS_KEY=` + fakeSecret + `","Line":"AWS_KEY=` + fakeSecret + `"}]`,
			check: func(t *testing.T, fs []store.Finding) {
				f := fs[0]
				if f.Category != CategorySecrets || f.Priority != 0 || f.FilePath != "u1/.env" {
					t.Fatalf("%+v", f)
				}
				all := f.RuleID + f.Title + f.Message + f.FilePath + f.PackageName + f.CVEID
				if strings.Contains(all, fakeSecret) {
					t.Fatal("シークレットの値が検出結果に含まれている")
				}
			},
		},
		{
			name: "gitleaks 空",
			tool: "gitleaks",
			data: `[]`,
			check: func(t *testing.T, fs []store.Finding) {
				if len(fs) != 0 {
					t.Fatal(fs)
				}
			},
		},
		{
			name: "checkov 単一フレームワーク",
			tool: "checkov",
			data: `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_20","check_name":"S3 bucket is public",
				"file_path":"/u1/main.tf","file_line_range":[1,8],"resource":"aws_s3_bucket.b","severity":null,"guideline":"https://example.com/g"}]}}`,
			check: func(t *testing.T, fs []store.Finding) {
				f := fs[0]
				if f.Severity != SevMedium || f.Priority != 2 || f.FilePath != "u1/main.tf" || *f.EndLine != 8 || f.ReferenceURL == "" {
					t.Fatalf("%+v", f)
				}
			},
		},
		{
			name: "checkov 複数フレームワーク",
			tool: "checkov",
			data: `[{"check_type":"terraform","results":{"failed_checks":[{"check_id":"A","check_name":"a","file_path":"/u1/a.tf","severity":"HIGH"}]}},
				{"check_type":"dockerfile","results":{"failed_checks":[{"check_id":"B","check_name":"b","file_path":"/u1/x.dockerfile"}]}}]`,
			check: func(t *testing.T, fs []store.Finding) {
				if len(fs) != 2 || fs[0].Priority != 1 || fs[1].RuleID != "B" {
					t.Fatalf("%+v", fs)
				}
			},
		},
		{
			name: "checkov 検出なし（サマリーだけ）",
			tool: "checkov",
			data: `{"passed":0,"failed":0,"skipped":0}`,
			check: func(t *testing.T, fs []store.Finding) {
				if len(fs) != 0 {
					t.Fatal(fs)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs, err := Parse(tt.tool, []byte(tt.data))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if f.Tool != tt.tool {
					t.Fatalf("tool = %q", f.Tool)
				}
			}
			tt.check(t, fs)
		})
	}
	if _, err := Parse("semgrep", []byte("not json")); err == nil {
		t.Fatal("不正な JSON でエラーにならない")
	}
}

func TestDockerArgsIsolation(t *testing.T) {
	m := Mounts{Source: "/data/src", Out: "/data/out", Rules: "/data/rules", Cache: "/data/cache"}
	for _, tool := range Tools() {
		t.Run(tool.Name, func(t *testing.T) {
			args, err := DockerArgs(tool, "img@sha256:x", m, DefaultLimits, "1000:1000")
			if err != nil {
				t.Fatal(err)
			}
			if args[0] != "create" {
				t.Fatalf("args[0] = %q", args[0])
			}
			joined := strings.Join(args, " ")
			for _, want := range []string{
				"--network none", "--pull never", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--user 1000:1000",
				"type=bind,source=/data/rules,target=/rules,readonly",
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("%q が無い: %s", want, joined)
				}
			}
			// スキャン対象は読み取り専用でマウントする。SBOM の照合（Issue #76）はコードを読まないので、マウントしない。
			if tool.NoSource == strings.Contains(joined, "type=bind,source=/data/src,target=/src,readonly") {
				t.Errorf("スキャン対象のマウントが不正: %s", joined)
			}
			// イメージは --entrypoint の直後
			i := slices.Index(args, "--entrypoint")
			if i < 0 || args[i+2] != "img@sha256:x" {
				t.Fatalf("entrypoint/image の位置が不正: %v", args)
			}
			if tool.NeedsCache != strings.Contains(joined, "target=/cache") {
				t.Errorf("キャッシュのマウントが不正")
			}
		})
	}
}

func TestDockerArgsVolume(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	m := Mounts{
		Source: filepath.Join(root, "projects", "1", "source"),
		Out:    filepath.Join(root, "projects", "1", "runs", "2", "semgrep"),
		Rules:  filepath.Join(root, "rules"),
		Cache:  filepath.Join(root, "trivy-cache"),
		Volume: "vulnora-data", DataDir: root,
	}
	args, err := DockerArgs(Tools()[0], "img", m, DefaultLimits, "65532:65532")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"type=volume,source=vulnora-data,target=/src,volume-subpath=projects/1/source,volume-nocopy,readonly",
		"type=volume,source=vulnora-data,target=/out,volume-subpath=projects/1/runs/2/semgrep,volume-nocopy",
		"type=volume,source=vulnora-data,target=/rules,volume-subpath=rules,volume-nocopy,readonly",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q が無い: %s", want, joined)
		}
	}
	if strings.Contains(joined, "type=bind") {
		t.Errorf("ボリュームモードでバインドマウントしている: %s", joined)
	}

	// データ保存先の外はマウントしない
	m.Source = filepath.Join(filepath.Dir(root), "elsewhere")
	if _, err := DockerArgs(Tools()[0], "img", m, DefaultLimits, "65532:65532"); err == nil {
		t.Fatal("データ保存先の外のパスでエラーにならない")
	}
}

func TestToolsDisableTelemetry(t *testing.T) {
	want := map[string][]string{
		"semgrep": {"--metrics=off", "--disable-version-check", "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"},
		// SBOM の照合（trivy sbom）には --skip-check-update が無い。SBOM を作る側（SBOMTool）は下で確かめる。
		"trivy":    {"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry"},
		"gitleaks": {"--redact", "--config"},
		"checkov":  {"--skip-download", "BC_SKIP_MAPPING=TRUE", "CKV_SKIP_PACKAGE_UPDATE_CHECK=true"},
	}
	for _, tool := range Tools() {
		joined := strings.Join(append(append([]string{}, tool.Args...), tool.Env...), " ")
		for _, w := range want[tool.Name] {
			if !strings.Contains(joined, w) {
				t.Errorf("%s: %q が無い", tool.Name, w)
			}
		}
		if strings.Contains(joined, "--config auto") || strings.Contains(joined, "p/") {
			t.Errorf("%s: レジストリのルールを参照している", tool.Name)
		}
	}
	sbom := strings.Join(SBOMTool().Args, " ")
	for _, w := range []string{"--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan", "--skip-version-check", "--disable-telemetry", "--format cyclonedx"} {
		if !strings.Contains(sbom, w) {
			t.Errorf("SBOM の作成: %q が無い", w)
		}
	}
}

// SBOM の照合はコードを読まないので、スキャン対象をマウントしない（Issue #76）。SBOM を作る側だけがマウントする。
func TestSBOMMatchDoesNotMountSource(t *testing.T) {
	m := Mounts{Source: "/data/src", Out: "/data/out", Rules: "/data/rules", Cache: "/data/cache"}
	match, err := DockerArgs(sbomMatchTool(), "img", m, DefaultLimits, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := DockerArgs(SBOMTool(), "img", m, DefaultLimits, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	if j := strings.Join(match, " "); strings.Contains(j, "target=/src") || !strings.Contains(j, "--network none") || !strings.Contains(j, "/out/"+SBOMFile) {
		t.Fatalf("照合: %s", j)
	}
	if j := strings.Join(gen, " "); !strings.Contains(j, "source=/data/src,target=/src,readonly") || !strings.Contains(j, "--network none") {
		t.Fatalf("作成: %s", j)
	}
}

// update-db の DB 取得コンテナはネットワークを使うため、Trivy 自身の送信停止の指定が欠けていないことを確かめる。
func TestUpdateArgsDisableTelemetry(t *testing.T) {
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	cmds, err := UpdateArgs(images, Mounts{Cache: "/data/cache"}, "1000:1000")
	if err != nil {
		t.Fatal(err)
	}
	var runs int
	for _, c := range cmds {
		joined := strings.Join(c, " ")
		switch c[0] {
		case "pull":
			if !strings.Contains(c[1], "@sha256:") {
				t.Errorf("digest で固定されていない: %s", c[1])
			}
		case "create":
			runs++
			for _, want := range []string{"--skip-version-check", "--disable-telemetry", "--pull never", "--read-only", "--cap-drop ALL"} {
				if !strings.Contains(joined, want) {
					t.Errorf("%q が無い: %s", want, joined)
				}
			}
			if strings.Contains(joined, "target=/src") {
				t.Errorf("DB 取得コンテナにスキャン対象をマウントしている: %s", joined)
			}
		default:
			t.Errorf("想定外のコマンド: %s", joined)
		}
	}
	if runs != 2 {
		t.Fatalf("DB 取得の実行数 = %d", runs)
	}
}

func TestImagesPinnedByDigest(t *testing.T) {
	images, err := Images()
	if err != nil {
		t.Fatal(err)
	}
	for name, ref := range images {
		if !strings.Contains(ref, "@sha256:") {
			t.Errorf("%s が digest で固定されていない: %s", name, ref)
		}
	}
}

// fakeRunner は docker CLI の代わりをする。create で結果ファイルを書き、inspect で終了コードを返す。
type fakeRunner struct {
	outputs  map[string]string // ツール名 → 結果ファイルの中身
	exit     map[string]int
	running  bool // true なら inspect が終了を返さない
	calls    [][]string
	created  map[string]string // コンテナID → ツール名
	removed  []string
	sbomRuns int // SBOM を作るコンテナを起動した回数
	// onCreate があれば、create のたびに引数を渡して呼ぶ（Issue #248。マウントを確かめる）。
	onCreate func(args []string)
}

func (f *fakeRunner) Run(_ context.Context, _ string, args []string) (Result, error) {
	f.calls = append(f.calls, args)
	if f.created == nil {
		f.created = map[string]string{}
	}
	switch args[0] {
	case "create":
		if f.onCreate != nil {
			f.onCreate(args)
		}
		var tool Tool
		for _, t := range Tools() {
			if slices.Contains(args, t.Entrypoint) {
				tool = t
			}
		}
		var out string
		for _, a := range args {
			if strings.HasSuffix(a, ",target=/out") {
				out = strings.TrimSuffix(strings.TrimPrefix(a, "type=bind,source="), ",target=/out")
			}
		}
		if slices.Contains(args, "cyclonedx") {
			// SCA の1段階目（SBOM の作成。Issue #76）。出力先に SBOM を書く。
			f.sbomRuns++
			if _, ok := f.outputs[tool.Name]; ok {
				_ = os.WriteFile(filepath.Join(out, SBOMFile), []byte(`{"bomFormat":"CycloneDX"}`), 0o600)
			}
		} else if body, ok := f.outputs[tool.Name]; ok {
			_ = os.WriteFile(filepath.Join(out, tool.OutFile), []byte(body), 0o600)
		}
		id := "c" + strconv.Itoa(len(f.created)+1)
		f.created[id] = tool.Name
		return Result{Stdout: id + "\n"}, nil
	case "inspect":
		if f.running {
			return Result{Stdout: "running 0\n"}, nil
		}
		id := args[len(args)-1]
		return Result{Stdout: "exited " + strconv.Itoa(f.exit[f.created[id]]) + "\n"}, nil
	case "rm":
		f.removed = append(f.removed, args[len(args)-1])
	}
	return Result{}, nil
}

func TestRunContainerRemovesOnTimeout(t *testing.T) {
	old := pollInterval
	pollInterval = 10 * time.Millisecond
	defer func() { pollInterval = old }()

	r := &fakeRunner{running: true}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := RunContainer(ctx, r, "docker", []string{"create", "--entrypoint", "semgrep", "img"})
	if err == nil {
		t.Fatal("タイムアウトでエラーにならない")
	}
	if !slices.Equal(r.removed, []string{"c1"}) {
		t.Fatalf("タイムアウトしたコンテナを削除していない: %v", r.removed)
	}
}

func TestRunContainerExitCode(t *testing.T) {
	r := &fakeRunner{exit: map[string]int{"semgrep": 2}}
	res, err := RunContainer(context.Background(), r, "docker", []string{"create", "--entrypoint", "semgrep", "img"})
	if err != nil || res.ExitCode != 2 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if !slices.Equal(r.removed, []string{"c1"}) {
		t.Fatalf("終了したコンテナを削除していない: %v", r.removed)
	}
}

func newScanner(t *testing.T, r Runner) (*Scanner, *store.Store, *workspace.Workspace) {
	t.Helper()
	ctx := context.Background()
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sc, err := NewScanner(st, ws, "docker", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	sc.Runner = r
	if _, err := st.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	if err := ws.EnsureProject(1); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ws.UploadSourceDir(1, 1), 0o700); err != nil {
		t.Fatal(err)
	}
	return sc, st, ws
}

func TestScannerStateTransitions(t *testing.T) {
	okOutputs := map[string]string{
		"semgrep":  `{"results":[{"check_id":"x.y","path":"/src/u1/a.py","start":{"line":1},"end":{"line":1},"extra":{"message":"m","severity":"WARNING"}}]}`,
		"trivy":    `{"Results":[]}`,
		"gitleaks": `[]`,
		"checkov":  `{"passed":0,"failed":0}`,
	}
	tests := []struct {
		name       string
		exit       map[string]int
		noTrivyDB  bool
		wantStatus string
		wantFailed []string
	}{
		{"すべて成功", nil, false, store.StatusSucceeded, nil},
		{"Checkov の検出あり（終了コード1）は成功", map[string]int{"checkov": 1}, false, store.StatusSucceeded, nil},
		{"一部失敗", map[string]int{"semgrep": 2}, false, store.StatusPartial, []string{"semgrep"}},
		{"DB が無ければ Trivy は失敗", nil, true, store.StatusPartial, []string{"trivy"}},
		{"すべて失敗", map[string]int{"semgrep": 2, "trivy": 1, "gitleaks": 1, "checkov": 2}, false, store.StatusFailed, []string{"semgrep", "trivy", "gitleaks", "checkov"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{outputs: okOutputs, exit: tt.exit}
			sc, st, ws := newScanner(t, r)
			if !tt.noTrivyDB {
				_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
			}
			ctx := context.Background()
			id, err := sc.Enqueue(ctx, 1)
			if err != nil {
				t.Fatal(err)
			}
			run, _ := st.GetScanRun(ctx, id)
			if run.Status != store.StatusQueued {
				t.Fatalf("status = %s", run.Status)
			}
			sc.execute(ctx, id)
			run, _ = st.GetScanRun(ctx, id)
			if run.Status != tt.wantStatus {
				t.Fatalf("status = %s, want %s (%+v)", run.Status, tt.wantStatus, run.Tasks)
			}
			var failed []string
			for _, task := range run.Tasks {
				if task.Status == store.StatusFailed {
					failed = append(failed, task.Tool)
				}
			}
			if !slices.Equal(failed, tt.wantFailed) {
				t.Fatalf("failed = %v, want %v", failed, tt.wantFailed)
			}
			// 失敗したツールの検出は含めない。semgrep が成功したときだけ1件ある
			wantTotal := 1
			if slices.Contains(tt.wantFailed, "semgrep") {
				wantTotal = 0
			}
			if run.Counts.Total != wantTotal {
				t.Fatalf("total = %d, want %d", run.Counts.Total, wantTotal)
			}
		})
	}
}

func TestEnqueueGuards(t *testing.T) {
	ctx := context.Background()
	t.Run("実行中は受け付けない", func(t *testing.T) {
		sc, _, _ := newScanner(t, &fakeRunner{})
		if _, err := sc.Enqueue(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := sc.Enqueue(ctx, 1); !errors.Is(err, ErrScanActive) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("スキャン対象が無ければ受け付けない", func(t *testing.T) {
		sc, _, ws := newScanner(t, &fakeRunner{})
		_ = os.RemoveAll(ws.SourceDir(1))
		if _, err := sc.Enqueue(ctx, 1); !errors.Is(err, ErrNoSource) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestFailInterruptedScans(t *testing.T) {
	sc, st, _ := newScanner(t, &fakeRunner{})
	ctx := context.Background()
	id, _ := sc.Enqueue(ctx, 1)
	_ = st.StartScanRun(ctx, id)
	n, err := st.FailInterruptedScans(ctx)
	if err != nil || n != 1 {
		t.Fatalf("n = %d, err = %v", n, err)
	}
	run, _ := st.GetScanRun(ctx, id)
	if run.Status != store.StatusFailed {
		t.Fatalf("status = %s", run.Status)
	}
	for _, task := range run.Tasks {
		if task.Status != store.StatusFailed {
			t.Fatalf("task %s status = %s", task.Tool, task.Status)
		}
	}
}

func TestWriteRules(t *testing.T) {
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	// 改変されたファイルが残っていても上書きする
	_ = os.WriteFile(filepath.Join(ws.RulesDir(), "gitleaks.toml"), []byte("tampered"), 0o600)
	if err := WriteRules(ws); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(ws.RulesDir(), "gitleaks.toml"))
	if err != nil || !strings.Contains(string(b), "useDefault = true") {
		t.Fatalf("gitleaks.toml = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(ws.RulesDir(), "semgrep", "vulnora.yaml")); err != nil {
		t.Fatal(err)
	}
}

func TestRelPath(t *testing.T) {
	tests := map[string]string{
		"/src/u1/a.py":    "u1/a.py",
		"/u1/main.tf":     "u1/main.tf",
		"u1/go.sum":       "u1/go.sum",
		"/src/../etc/x":   "etc/x",
		"":                "",
		"\\src\\u2\\b.go": "u2/b.go",
	}
	for in, want := range tests {
		if got := relPath(in); got != want {
			t.Errorf("relPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestScannerCarriesOverStatus は、再スキャンしても同じ検出のステータスが引き継がれることを、スキャンの実行を通して確かめる（Issue #15）。
func TestScannerCarriesOverStatus(t *testing.T) {
	outputs := map[string]string{
		"semgrep":  `{"results":[{"check_id":"x.y","path":"/src/u1/a.py","start":{"line":2},"end":{"line":2},"extra":{"message":"m","severity":"WARNING"}}]}`,
		"trivy":    `{"Results":[]}`,
		"gitleaks": `[]`,
		"checkov":  `{"passed":0,"failed":0}`,
	}
	sc, st, ws := newScanner(t, &fakeRunner{outputs: outputs})
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	if err := os.WriteFile(filepath.Join(ws.UploadSourceDir(1, 1), "a.py"), []byte("import os\nos.system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	scanOnce := func() store.Finding {
		t.Helper()
		id, err := sc.Enqueue(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		sc.execute(ctx, id)
		fs, total, err := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
		if err != nil || total != 1 {
			t.Fatalf("total = %d, err = %v", total, err)
		}
		return fs[0]
	}
	first := scanOnce()
	if first.Track == nil || first.Track.Status != store.TrackOpen {
		t.Fatalf("1回目: %+v", first.Track)
	}
	if _, _, err := st.UpdateTrack(ctx, first.Track.ID, store.TrackInput{Status: store.TrackFalsePositive, StatusReason: "テスト用のコード"}); err != nil {
		t.Fatal(err)
	}
	second := scanOnce()
	if second.ID == first.ID || second.Track == nil || second.Track.ID != first.Track.ID || second.Track.Status != store.TrackFalsePositive {
		t.Fatalf("2回目: id = %d, track = %+v", second.ID, second.Track)
	}
}
