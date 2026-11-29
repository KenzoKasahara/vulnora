package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNpmPackages(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "package-lock.json"), `{"packages":{
		"": {"name":"app"},
		"node_modules/mermaid": {"version":"1.0.0","license":"MIT"},
		"node_modules/elkjs": {"version":"0.12.0","license":"EPL-2.0"},
		"node_modules/@types/d3": {"version":"7.0.0","license":"MIT"},
		"node_modules/vite": {"version":"8.0.0","license":"MIT","dev":true},
		"node_modules/fsevents": {"version":"2.0.0","license":"MIT","devOptional":true},
		"node_modules/mermaid/node_modules/khroma": {"version":"2.1.0"},
		"node_modules/dompurify": {"version":"3.0.0","license":"(MPL-2.0 OR Apache-2.0)"}
	}}`)
	writeFile(t, filepath.Join(dir, "node_modules/mermaid/LICENSE"), "MIT text\r\n")
	writeFile(t, filepath.Join(dir, "node_modules/mermaid/node_modules/khroma/license"), "khroma text")
	writeFile(t, filepath.Join(dir, "node_modules/dompurify/LICENSE"), "dual text")

	got, err := npmPackages(dir, []string{"elkjs"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got {
		names = append(names, e.Name+"@"+e.Version)
	}
	// 開発用、型の定義、外したもの（elkjs）は入れない。入れ子の node_modules の中も集める。
	if want := "dompurify@3.0.0 khroma@2.1.0 mermaid@1.0.0"; strings.Join(names, " ") != want {
		t.Fatalf("names = %v, want %s", names, want)
	}
	if got[2].Text != "MIT text" {
		t.Fatalf("改行をそろえていない: %q", got[2].Text)
	}

	var buf bytes.Buffer
	write(&buf, nil, got)
	out := buf.String()
	for _, want := range []string{"### dompurify 3.0.0 (MPL-2.0 OR Apache-2.0)\n", "### mermaid 1.0.0 (MIT)\n", "### khroma 2.1.0\n", "khroma text"} {
		if !strings.Contains(out, want) {
			t.Fatalf("出力に %q が無い:\n%s", want, out)
		}
	}
	if strings.Contains(out, "elkjs") {
		t.Fatal("外したパッケージが出力にある")
	}
}

func TestReadLicense(t *testing.T) {
	dir := t.TempDir()
	if text, err := readLicense(filepath.Join(dir, "missing")); err != nil || text != "" {
		t.Fatalf("無いディレクトリ: %q %v", text, err)
	}
	writeFile(t, filepath.Join(dir, "LICENSE-MIT"), "mit")
	writeFile(t, filepath.Join(dir, "LICENSE-APACHE"), "apache")
	writeFile(t, filepath.Join(dir, "README.md"), "readme")
	text, err := readLicense(dir)
	if err != nil || text != "apache\n\nmit" {
		t.Fatalf("readLicense = %q, %v", text, err)
	}
}

func TestReadLicenseIncludesNotice(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "LICENSE"), "apache")
	writeFile(t, filepath.Join(dir, "NOTICE"), "notice")
	if text, err := readLicense(dir); err != nil || text != "apache\n\nnotice" {
		t.Fatalf("readLicense = %q, %v", text, err)
	}
}

// writeDockerSource は、ビルドで取り出す docker/cli のソースのライセンスのファイルを作る。
func writeDockerSource(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "LICENSE"), "docker apache")
	writeFile(t, filepath.Join(dir, "NOTICE"), "docker notice")
	writeFile(t, filepath.Join(dir, "VERSION"), "29.9.2\n")
	writeFile(t, filepath.Join(dir, "COMMIT"), "a82e528901260c8df6073311379eac65f92db204\n")
	writeFile(t, filepath.Join(dir, "vendor/modules.txt"), `# dario.cat/mergo v1.0.2
## explicit; go 1.13
dario.cat/mergo
# github.com/docker/libtrust v0.0.0-20160708172513-aabc10ec26b7
## explicit
# github.com/example/replaced v1.0.0 => github.com/fork/replaced v1.0.1
github.com/example/replaced/sub
`)
	writeFile(t, filepath.Join(dir, "vendor/dario.cat/mergo/LICENSE"), "mergo bsd")
	writeFile(t, filepath.Join(dir, "vendor/github.com/example/replaced/LICENSE"), "replaced mit")
}

func TestDockerCLI(t *testing.T) {
	dir := t.TempDir()
	writeDockerSource(t, dir)
	got, err := dockerCLI(dir)
	if err != nil {
		t.Fatal(err)
	}
	var heads []string
	for _, e := range got {
		heads = append(heads, e.Name+" "+e.Version)
	}
	// パッケージを取り込んでいない libtrust は入れない。1件目は docker/cli。
	want := "github.com/docker/cli 29.9.2|dario.cat/mergo v1.0.2|github.com/example/replaced v1.0.0 => github.com/fork/replaced v1.0.1"
	if strings.Join(heads, "|") != want {
		t.Fatalf("entries = %q, want %q", heads, want)
	}
	if got[0].Text != "docker apache\n\ndocker notice" {
		t.Fatalf("docker/cli の本文 = %q", got[0].Text)
	}

	var buf bytes.Buffer
	writeDockerCLI(&buf, got, entry{Name: "Go standard library", Version: "go1.27.3", License: "BSD-3-Clause", Text: "go bsd"})
	out := buf.String()
	for _, w := range []string{"### github.com/docker/cli 29.9.2 (Apache-2.0)\n", "### Go standard library (BSD-3-Clause)\n", "go bsd", "mergo bsd", "replaced mit"} {
		if !strings.Contains(out, w) {
			t.Fatalf("出力に %q が無い:\n%s", w, out)
		}
	}

	// 取り込んでいるモジュールにライセンスが無ければエラーにする。
	if err := os.Remove(filepath.Join(dir, "vendor/dario.cat/mergo/LICENSE")); err != nil {
		t.Fatal(err)
	}
	if _, err := dockerCLI(dir); err == nil {
		t.Fatal("ライセンスの無いモジュールがあるのにエラーにならない")
	}
}

func TestMatchDockerBuild(t *testing.T) {
	const commit = "a82e528901260c8df6073311379eac65f92db204"
	ldflags := ` -X "github.com/docker/cli/cli/version.GitCommit=a82e528" -X "github.com/docker/cli/cli/version.BuildTime=2026-10-20T18:44:02Z" -X "github.com/docker/cli/cli/version.Version=29.9.2" -linkmode external -extldflags -static`
	tests := []struct {
		name            string
		ldflags         string
		version, commit string
		ok              bool
	}{
		{"版とコミットが合う", ldflags, "29.9.2", commit, true},
		{"版が違う", ldflags, "29.9.3", commit, false},
		{"コミットが違う", ldflags, "29.9.2", "b" + commit[1:], false},
		{"版とコミットが埋め込まれていない", "-s -w", "29.9.2", commit, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := matchDockerBuild(tt.ldflags, tt.version, tt.commit); (err == nil) != tt.ok {
				t.Fatalf("err = %v, ok = %v", err, tt.ok)
			}
		})
	}
}
