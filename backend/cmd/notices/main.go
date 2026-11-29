// Command notices は、配布物に入れる第三者のライセンスの一覧（THIRD_PARTY_NOTICES.md）を作る（Issue #94）。
//
// vulnora のバイナリには、Go の依存と、画面の依存（Vite でまとめた JavaScript）が入る。両方のライセンスの本文を集める。
//
//	notices -frontend ../frontend -o THIRD_PARTY_NOTICES.md
//
// Go の依存は、配る組み合わせ（OS と CPU）ごとに `go list -deps` で、実際にリンクされるモジュールだけを集める。
// 画面の依存は、package-lock.json の開発用でないパッケージを集める。型の定義（@types/）と、成果物から外したもの
// （-exclude。既定は elkjs。Issue #93）は入れない。Go の依存にライセンスのファイルが無ければ、エラーにする。
// リリースのビルド（infra/Dockerfile の dist ステージ）から呼ぶ。外部通信はしない。
//
// 実行用のイメージに同梱する docker CLI（Issue #130）のライセンスの一覧は、-dockercli を付けて別に作る。
//
//	notices -dockercli <docker/cli のソースのライセンスのファイル> -dockercli-bin <docker のバイナリ> -o THIRD_PARTY_NOTICES-docker-cli.md
//
// 公式の docker CLI は GOPATH モードでビルドされていて、バイナリに Go のモジュールの一覧が無い。そのため、同じ版の
// docker/cli のソースの vendor/modules.txt から、パッケージを取り込んでいるモジュールを集める。バイナリに埋め込まれた
// 版とコミットがソースと合わなければ、エラーにする（docker CLI の版を上げて、ソースの版を上げ忘れたときに気づくため）。
package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// targets は配る組み合わせ（Issue #94。要件定義書 v4 15章「公開の準備で決めたこと」）。
var targets = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"}

// licenseFile は、ライセンスの本文のファイルとみなす名前の始まり（小文字で比べる）。
// NOTICE は、Apache-2.0 で配布物に引き継ぐことになっているので、一緒に入れる（Issue #130）。
var licenseFile = []string{"license", "licence", "copying", "unlicense", "notice"}

type entry struct {
	Name    string
	Version string
	License string // 分かれば SPDX の名前。Go の依存は空
	Text    string // ライセンスの本文。見つからなければ空
}

func main() {
	frontend := flag.String("frontend", "../frontend", "画面のディレクトリ（package-lock.json と node_modules がある）")
	pkg := flag.String("pkg", "./cmd/vulnora", "Go の依存を集めるパッケージ")
	exclude := flag.String("exclude", "elkjs", "成果物から外した npm のパッケージ（カンマ区切り）")
	out := flag.String("o", "THIRD_PARTY_NOTICES.md", "出力先")
	dockerSrc := flag.String("dockercli", "", "docker/cli のソースのライセンスのファイル（LICENSE、NOTICE、VERSION、COMMIT、vendor/）のディレクトリ。付けると docker CLI の一覧だけを作る")
	dockerBin := flag.String("dockercli-bin", "", "同梱する docker のバイナリ（-dockercli と一緒に使う。版とコミットを突き合わせる）")
	flag.Parse()

	stdlib, err := goStdlib()
	if err != nil {
		fail(err)
	}
	if *dockerSrc != "" {
		if err := checkDockerBinary(*dockerBin, *dockerSrc); err != nil {
			fail(err)
		}
		deps, err := dockerCLI(*dockerSrc)
		if err != nil {
			fail(err)
		}
		var buf bytes.Buffer
		writeDockerCLI(&buf, deps, stdlib)
		if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // G306: 配布物に入れる公開の文書
			fail(err)
		}
		fmt.Printf("%s: docker CLI と Go のモジュール %d 件\n", *out, len(deps)-1)
		return
	}

	goDeps, err := goModules(*pkg)
	if err != nil {
		fail(err)
	}
	// バイナリには Go の標準ライブラリも入る（Issue #130）。
	goDeps = append([]entry{stdlib}, goDeps...)
	npmDeps, err := npmPackages(*frontend, strings.Split(*exclude, ","))
	if err != nil {
		fail(err)
	}
	var buf bytes.Buffer
	write(&buf, goDeps, npmDeps)
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // G306: 配布物に入れる公開の文書
		fail(err)
	}
	fmt.Printf("%s: Go %d 件、npm %d 件\n", *out, len(goDeps), len(npmDeps))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "notices:", err)
	os.Exit(1)
}

type goModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
}

// goModules は、配る組み合わせのどれかでリンクされる Go のモジュールを返す。
func goModules(pkg string) ([]entry, error) {
	mods := map[string]goModule{}
	for _, t := range targets {
		goos, goarch, _ := strings.Cut(t, "/")
		cmd := exec.CommandContext(context.Background(), "go", "list", "-deps", "-json=Module", pkg) //nolint:gosec // G204: 引数は固定
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list (%s): %w", t, err)
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		for {
			var p struct{ Module *goModule }
			if err := dec.Decode(&p); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, err
			}
			// 標準ライブラリのパッケージは Module を持たない。
			if p.Module != nil && !p.Module.Main {
				mods[p.Module.Path] = *p.Module
			}
		}
	}
	var out []entry
	for _, m := range mods {
		text, err := readLicense(m.Dir)
		if err != nil {
			return nil, err
		}
		if text == "" {
			return nil, fmt.Errorf("%s %s にライセンスのファイルがありません", m.Path, m.Version)
		}
		out = append(out, entry{Name: m.Path, Version: m.Version, Text: text})
	}
	sortEntries(out)
	return out, nil
}

// goStdlib は、Go の標準ライブラリのライセンス（GOROOT の LICENSE）を返す。
func goStdlib() (entry, error) {
	b, err := exec.CommandContext(context.Background(), "go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return entry{}, fmt.Errorf("go env: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		return entry{}, fmt.Errorf("go env の出力が読めません: %q", b)
	}
	goroot, version := strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])
	text, err := readLicense(goroot)
	if err != nil {
		return entry{}, err
	}
	if text == "" {
		return entry{}, fmt.Errorf("%s にライセンスのファイルがありません", goroot)
	}
	return entry{Name: "Go standard library", Version: version, License: "BSD-3-Clause", Text: text}, nil
}

// dockerCLI は、docker/cli と、その vendor/ のうちパッケージを取り込んでいるモジュールのライセンスを返す。
// 1件目が docker/cli。モジュールにライセンスのファイルが無ければ、エラーにする。
func dockerCLI(dir string) ([]entry, error) {
	version, _, err := dockerSource(dir)
	if err != nil {
		return nil, err
	}
	text, err := readLicense(dir)
	if err != nil {
		return nil, err
	}
	if text == "" {
		return nil, fmt.Errorf("%s に docker/cli のライセンスのファイルがありません", dir)
	}
	mods, err := vendoredModules(filepath.Join(dir, "vendor", "modules.txt"))
	if err != nil {
		return nil, err
	}
	var deps []entry
	for _, m := range mods {
		text, err := readLicense(filepath.Join(dir, "vendor", filepath.FromSlash(m.Name)))
		if err != nil {
			return nil, err
		}
		if text == "" {
			return nil, fmt.Errorf("%s %s にライセンスのファイルがありません", m.Name, m.Version)
		}
		m.Text = text
		deps = append(deps, m)
	}
	sortEntries(deps)
	return append([]entry{{Name: "github.com/docker/cli", Version: version, License: "Apache-2.0", Text: text}}, deps...), nil
}

// dockerSource は、docker/cli のソースの版（VERSION）とコミット（COMMIT）を返す。
func dockerSource(dir string) (version, commit string, err error) {
	v, err := os.ReadFile(filepath.Join(dir, "VERSION")) //nolint:gosec // G304: ビルドで取り出したファイル
	if err != nil {
		return "", "", err
	}
	c, err := os.ReadFile(filepath.Join(dir, "COMMIT")) //nolint:gosec // G304: ビルドで取り出したファイル
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(string(v)), strings.TrimSpace(string(c)), nil
}

// vendoredModules は、vendor/modules.txt のうち、パッケージを1つ以上取り込んでいるモジュールを返す。
// 一覧に載っていてもパッケージを取り込んでいないモジュールは、バイナリに入らないので除く。
func vendoredModules(path string) ([]entry, error) {
	f, err := os.Open(path) //nolint:gosec // G304: ビルドで取り出したファイル
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []entry
	var cur *entry
	used := false
	flush := func() {
		if cur != nil && used {
			out = append(out, *cur)
		}
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "## "):
		case strings.HasPrefix(line, "# "):
			flush()
			fields := strings.Fields(strings.TrimPrefix(line, "# "))
			if len(fields) < 2 {
				return nil, fmt.Errorf("modules.txt の行が読めません: %q", line)
			}
			cur, used = &entry{Name: fields[0], Version: strings.Join(fields[1:], " ")}, false
		default:
			used = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

// checkDockerBinary は、docker のバイナリに埋め込まれた版とコミットが、ソースのものと合うかを確かめる。
func checkDockerBinary(bin, src string) error {
	if bin == "" {
		return errors.New("-dockercli-bin を指定してください")
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		return fmt.Errorf("%s: %w", bin, err)
	}
	version, commit, err := dockerSource(src)
	if err != nil {
		return err
	}
	var ldflags string
	for _, s := range info.Settings {
		if s.Key == "-ldflags" {
			ldflags = s.Value
		}
	}
	return matchDockerBuild(ldflags, version, commit)
}

// matchDockerBuild は、docker のビルドの -ldflags に埋め込まれた版とコミットを、ソースの版とコミットと突き合わせる。
// バイナリのコミットは短い形（a82e528 など）なので、ソースのコミットの先頭と比べる。
func matchDockerBuild(ldflags, version, commit string) error {
	const pkg = "github.com/docker/cli/cli/version."
	var gotVersion, gotCommit string
	for _, f := range strings.Fields(strings.ReplaceAll(ldflags, `"`, " ")) {
		switch {
		case strings.HasPrefix(f, pkg+"Version="):
			gotVersion = strings.TrimPrefix(f, pkg+"Version=")
		case strings.HasPrefix(f, pkg+"GitCommit="):
			gotCommit = strings.TrimPrefix(f, pkg+"GitCommit=")
		}
	}
	if gotVersion == "" || gotCommit == "" {
		return errors.New("docker のバイナリから版とコミットを読めません")
	}
	if gotVersion != version || !strings.HasPrefix(commit, gotCommit) {
		return fmt.Errorf("docker のバイナリ（%s、%s）と、ライセンスを集めたソース（%s、%s）が合いません。infra/Dockerfile の DOCKER_CLI_VERSION と DOCKER_CLI_COMMIT を、同梱する docker CLI に合わせてください", gotVersion, gotCommit, version, commit)
	}
	return nil
}

type lockFile struct {
	Packages map[string]struct {
		Version     string `json:"version"`
		License     string `json:"license"`
		Dev         bool   `json:"dev"`
		DevOptional bool   `json:"devOptional"`
	} `json:"packages"`
}

// npmPackages は、package-lock.json の開発用でないパッケージを返す。
func npmPackages(frontend string, exclude []string) ([]entry, error) {
	b, err := os.ReadFile(filepath.Join(frontend, "package-lock.json")) //nolint:gosec // G304: リポジトリの中のファイル
	if err != nil {
		return nil, err
	}
	var lock lockFile
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	seen := map[string]bool{}
	var out []entry
	for key, p := range lock.Packages {
		if key == "" || p.Dev || p.DevOptional {
			continue
		}
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 {
			continue
		}
		name := key[i+len("node_modules/"):]
		if strings.HasPrefix(name, "@types/") || excluded(name, exclude) || seen[name+"@"+p.Version] {
			continue
		}
		seen[name+"@"+p.Version] = true
		text, err := readLicense(filepath.Join(frontend, filepath.FromSlash(key)))
		if err != nil {
			return nil, err
		}
		out = append(out, entry{Name: name, Version: p.Version, License: p.License, Text: text})
	}
	sortEntries(out)
	return out, nil
}

func excluded(name string, exclude []string) bool {
	for _, e := range exclude {
		if e = strings.TrimSpace(e); e != "" && name == e {
			return true
		}
	}
	return false
}

// readLicense は、dir の直下のライセンスのファイルを読む。無ければ空を返す。
func readLicense(dir string) (string, error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var names []string
	for _, d := range des {
		lower := strings.ToLower(d.Name())
		for _, p := range licenseFile {
			if !d.IsDir() && strings.HasPrefix(lower, p) {
				names = append(names, d.Name())
				break
			}
		}
	}
	sort.Strings(names)
	var texts []string
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n)) //nolint:gosec // G304: 依存のディレクトリの中のファイル
		if err != nil {
			return "", err
		}
		texts = append(texts, strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")))
	}
	return strings.Join(texts, "\n\n"), nil
}

func sortEntries(es []entry) {
	sort.Slice(es, func(i, j int) bool {
		if es[i].Name != es[j].Name {
			return es[i].Name < es[j].Name
		}
		return es[i].Version < es[j].Version
	})
}

func write(w io.Writer, goDeps, npmDeps []entry) {
	fmt.Fprintln(w, "# Third-party notices")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The vulnora binary includes the following third-party software. vulnora itself is licensed under the Apache License, Version 2.0 (see LICENSE).")
	fmt.Fprintln(w, "The scanning tools (Semgrep, Trivy, Gitleaks, Checkov) and Marp CLI are not included; they are separate container images governed by their own licenses.")
	section(w, "Go modules", goDeps)
	section(w, "Web UI (npm packages bundled into the binary)", npmDeps)
}

func writeDockerCLI(w io.Writer, deps []entry, stdlib entry) {
	fmt.Fprintln(w, "# Third-party notices: docker CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The vulnora container image includes the docker CLI binary (statically linked), which vulnora uses to start the scanning containers.")
	fmt.Fprintln(w, "The docker CLI is licensed under the Apache License, Version 2.0. It includes the Go standard library and the following Go modules vendored in its source.")
	fmt.Fprintln(w, "The licenses of the software in the vulnora binary itself are listed in THIRD_PARTY_NOTICES.md.")
	section(w, "docker CLI", deps[:1])
	// docker CLI のビルドに使った Go の版は、ここで使う Go と違う。ライセンスの本文は同じなので、版は書かない。
	stdlib.Version = ""
	section(w, "Go standard library", []entry{stdlib})
	section(w, "Go modules vendored in the docker CLI", deps[1:])
}

func section(w io.Writer, title string, es []entry) {
	fmt.Fprintf(w, "\n## %s\n", title)
	for _, e := range es {
		head := strings.TrimSpace(e.Name + " " + e.Version)
		switch {
		case strings.HasPrefix(e.License, "("):
			head += " " + e.License
		case e.License != "":
			head += " (" + e.License + ")"
		}
		fmt.Fprintf(w, "\n### %s\n\n", head)
		if e.Text == "" {
			fmt.Fprintln(w, "No license file is included in the package. See the license field above.")
			continue
		}
		fence := "```"
		for strings.Contains(e.Text, fence) {
			fence += "`"
		}
		fmt.Fprintf(w, "%stext\n%s\n%s\n", fence, e.Text, fence)
	}
}
