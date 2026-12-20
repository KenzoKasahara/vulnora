package diagram

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTree は一時ディレクトリにテスト用のファイルを作り、そのルートを返す。
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"flowchart", "flowchart LR\n  a --> b\n", "flowchart LR\n  a --> b", false},
		{"CRLF をそろえる", "graph TD\r\n  a --> b\r\n", "graph TD\n  a --> b", false},
		{"コメントの後に種類", "%% メモ\n\nflowchart TD\n a-->b", "%% メモ\n\nflowchart TD\n a-->b", false},
		{"フロントマターの後に種類", "---\ntitle: x\n---\nC4Context\n", "---\ntitle: x\n---\nC4Context", false},
		{"architecture-beta", "architecture-beta\n  service a(server)[A]", "architecture-beta\n  service a(server)[A]", false},
		{"空", "  \n ", "", true},
		{"Mermaid でない文章", "これは構成の説明です", "", true},
		{"構成図でない種類", "pie title x\n \"a\": 1", "", true},
		{"コードブロックの区切りを含む", "flowchart LR\n a --> b\n```\n# 見出し", "", true},
		{"制御文字", "flowchart LR\n a\x1b[31m --> b", "", true},
		{"UTF-8 でない", "flowchart LR\n a\xff --> b", "", true},
		{"大きすぎる", "flowchart LR\n" + strings.Repeat("a --> b\n", MaxMermaidBytes/8), "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Normalize(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !IsInvalid(err) {
				t.Fatalf("利用者に見せてよいエラーではない: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// アップロードの検証: 拡張子と内容の両方を確かめる。
func TestParseUpload(t *testing.T) {
	md := "# 設計\n\n```js\nconsole.log(1)\n```\n\n```mermaid\nflowchart LR\n  web --> db\n```\n\n~~~mermaid\ngraph TD\n  x --> y\n~~~\n"
	tests := []struct {
		name    string
		file    string
		data    string
		want    string
		wantErr bool
	}{
		{".mmd", "arch.mmd", "flowchart LR\n  web --> db\n", "flowchart LR\n  web --> db", false},
		{".md は最初の Mermaid のブロック", "ARCH.MD", md, "flowchart LR\n  web --> db", false},
		{".md で最初のブロックが構成図でなければ次を使う", "a.md", "```mermaid\npie\n```\n```mermaid\ngraph TD\n a-->b\n```", "graph TD\n a-->b", false},
		{".md に Mermaid が無い", "a.md", "# 設計\n本文だけ", "", true},
		{"画像は受け付けない", "arch.png", "\x89PNG\r\n", "", true},
		{"SVG は受け付けない", "arch.svg", "<svg onload=\"alert(1)\"></svg>", "", true},
		{"拡張子は .mmd でも中身が Mermaid でない", "arch.mmd", "<script>alert(1)</script>", "", true},
		{"拡張子は .mmd でも中身がバイナリ", "arch.mmd", "flowchart LR\n\x00\x01", "", true},
		{"拡張子なし", "arch", "flowchart LR\n a-->b", "", true},
		{"ファイル名が空", "", "flowchart LR\n a-->b", "", true},
		{"大きすぎる", "a.md", strings.Repeat("a", MaxUploadBytes+1), "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseUpload(tt.file, []byte(tt.data))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !IsInvalid(err) {
				t.Fatalf("利用者に見せてよいエラーではない: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFindCandidates(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/README.md":             "# app\n\n```mermaid\nflowchart LR\n  a --> b\n```\n",
		"u1/docs/architecture.md":  "```mermaid\ngraph TD\n  web --> db\n```\n\n```mermaid\npie\n \"a\": 1\n```\n\n```mermaid\nC4Context\n```\n",
		"u1/docs/notes.md":         "Mermaid は無い",
		"u1/diagrams/system.mmd":   "flowchart TD\n  x --> y\n",
		"u1/src/main.go":           "package main\n",
		"u1/node_modules/x/doc.md": "```mermaid\nflowchart LR\n  ignored --> me\n```\n",
	})
	got, err := FindCandidates(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		path  string
		index int
	}
	want := []row{
		// 構成図らしい名前、README、そのほかの順。構成図でない種類（pie）は候補にしない。
		{"u1/diagrams/system.mmd", 1},
		{"u1/docs/architecture.md", 1},
		{"u1/docs/architecture.md", 3},
		{"u1/README.md", 1},
	}
	if len(got) != len(want) {
		t.Fatalf("候補 = %+v", got)
	}
	keys := map[string]bool{}
	for i, w := range want {
		if got[i].Path != w.path || got[i].Index != w.index {
			t.Fatalf("候補[%d] = %s #%d, want %s #%d", i, got[i].Path, got[i].Index, w.path, w.index)
		}
		if len(got[i].Key) != 32 || keys[got[i].Key] {
			t.Fatalf("key が不正か重複: %q", got[i].Key)
		}
		keys[got[i].Key] = true
	}
	if got[1].Mermaid != "graph TD\n  web --> db" {
		t.Fatalf("mermaid = %q", got[1].Mermaid)
	}

	// 取り込んだものが無いプロジェクトでは、候補は空。
	empty, err := FindCandidates(t.Context(), t.TempDir())
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty = %+v, err = %v", empty, err)
	}
}

// スキャン対象の外を指すシンボリックリンクは読まない。
func TestFindCandidatesIgnoresSymlink(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret.md": "```mermaid\nflowchart LR\n  secret --> leak\n```\n"})
	root := writeTree(t, map[string]string{"u1/main.go": "package main\n"})
	if err := os.Symlink(filepath.Join(outside, "secret.md"), filepath.Join(root, "u1", "architecture.md")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "u1", "docs")); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	got, err := FindCandidates(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("リンクの先を読んでいる: %+v", got)
	}
}

const composeSample = `# サンプル
version: "3.9"
services:
  web:
    image: nginx:1.27 # 入口
    ports:
      - "8080:80"
      - 127.0.0.1:8443:443/tcp
    depends_on:
      - api
  api:
    build: ./api
    depends_on:
      db:
        condition: service_healthy
      cache:
        condition: service_started
    ports: ["3000:3000"]
  db:
    image: "postgres:16"
    volumes:
      - data:/var/lib/postgresql/data
  cache:
    image: redis:7
volumes:
  data:
`

func TestParseCompose(t *testing.T) {
	got := parseCompose(composeSample)
	want := []composeService{
		{name: "web", image: "nginx:1.27", ports: []string{"8080", "127.0.0.1:8443"}, dependsOn: []string{"api"}},
		{name: "api", ports: []string{"3000"}, dependsOn: []string{"db", "cache"}},
		{name: "db", image: "postgres:16"},
		{name: "cache", image: "redis:7"},
	}
	if len(got) != len(want) {
		t.Fatalf("services = %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.name != w.name || g.image != w.image || strings.Join(g.ports, "|") != strings.Join(w.ports, "|") || strings.Join(g.dependsOn, "|") != strings.Join(w.dependsOn, "|") {
			t.Fatalf("services[%d] = %+v, want %+v", i, g, w)
		}
	}
	if s := parseCompose("name: x\nvolumes:\n  data:\n"); len(s) != 0 {
		t.Fatalf("services が無いファイル: %+v", s)
	}
}

const k8sSample = `apiVersion: apps/v1
kind: Deployment
metadata:
  labels:
    name: wrong
  name: shop
spec:
  template:
    metadata:
      labels:
        app: shop
    spec:
      containers:
        - name: app
          image: example/shop:1.0
---
apiVersion: v1
kind: Service
metadata:
  name: shop
spec:
  type: LoadBalancer
  selector:
    app: shop
---
apiVersion: v1
kind: Service
metadata:
  name: internal
spec:
  type: ClusterIP
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: front
spec:
  rules:
    - http:
        paths:
          - path: /
            backend:
              service:
                name: shop
                port:
                  number: 80
---
# Kubernetes のマニフェストではない
kind: Something
name: x
`

func TestParseK8s(t *testing.T) {
	got := parseK8s(k8sSample)
	want := []k8sObject{
		{kind: "Deployment", name: "shop", image: "example/shop:1.0"},
		{kind: "Service", name: "shop", exposed: "LoadBalancer"},
		{kind: "Service", name: "internal"},
		{kind: "Ingress", name: "front", backends: []string{"shop"}},
	}
	if len(got) != len(want) {
		t.Fatalf("objects = %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.kind != w.kind || g.name != w.name || g.image != w.image || g.exposed != w.exposed || strings.Join(g.backends, "|") != strings.Join(w.backends, "|") {
			t.Fatalf("objects[%d] = %+v, want %+v", i, g, w)
		}
	}
}

const tfSample = `resource "aws_lb" "front" {
  name = "front"
}

resource "aws_instance" "app" {
  ami = "ami-123"
  # aws_s3_bucket.ignored はコメントなので拾わない
  user_data = templatefile("x", { db = aws_db_instance.main.address, q = aws_sqs_queue.jobs.url })
}

resource "aws_db_instance" "main" {
  engine = "postgres"
}

resource "aws_sqs_queue" "jobs" {}

resource "aws_s3_bucket" "ignored" {}

resource "aws_iam_role" "role" {
  name = aws_instance.app.id
}
`

func TestParseTerraform(t *testing.T) {
	got := parseTerraform(tfSample)
	if len(got) != 6 {
		t.Fatalf("resources = %+v", got)
	}
	app := got[1]
	if app.typ != "aws_instance" || app.name != "app" || len(app.refs) != 2 || app.refs[0] != [2]string{"aws_db_instance", "main"} || app.refs[1] != [2]string{"aws_sqs_queue", "jobs"} {
		t.Fatalf("app = %+v", app)
	}
}

// IaC からの組み立て。IaC があれば、依存関係のファイルがあっても IaC を使い、注意書きは付けない。
func TestGenerateFromIaC(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/docker-compose.yml": composeSample,
		"u1/k8s/app.yaml":       k8sSample,
		"u1/infra/main.tf":      tfSample,
		"u1/package.json":       `{"dependencies":{"express":"4.0.0","mysql2":"3.0.0"}}`,
		"u1/.github/ci.yml":     "name: ci\non: push\n",
	})
	got, err := Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != OriginIaC || got.Inferred {
		t.Fatalf("origin = %s, inferred = %v", got.Origin, got.Inferred)
	}
	if strings.Contains(got.Mermaid, InferredNote) {
		t.Fatal("IaC から作った図に推定の注意書きが付いている")
	}
	if _, err := Normalize(got.Mermaid); err != nil {
		t.Fatalf("作った図が検証を通らない: %v\n%s", err, got.Mermaid)
	}
	for _, want := range []string{
		"flowchart LR",
		`(["利用者・外部"])`,
		`{{"web<br/>nginx:1.27"}}`,                 // 入口
		`[("db<br/>postgres:16")]`,                 // DB
		`[("cache<br/>redis:7")]`,                  // キャッシュ
		`-->|"8080, 127.0.0.1:8443"|`,              // 公開しているポート
		`["shop<br/>Deployment example/shop:1.0"]`, // Kubernetes のワークロード
		`{{"shop<br/>Service LoadBalancer"}}`,
		`{{"front<br/>Ingress"}}`,
		`{{"front<br/>aws_lb"}}`,
		`[("main<br/>aws_db_instance")]`,
		`[["jobs<br/>aws_sqs_queue"]]`,
	} {
		if !strings.Contains(got.Mermaid, want) {
			t.Errorf("図に %s が無い\n%s", want, got.Mermaid)
		}
	}
	for _, notWant := range []string{"internal", "aws_iam_role", "MySQL", "Something"} {
		if strings.Contains(got.Mermaid, notWant) {
			t.Errorf("図に %s が出ている\n%s", notWant, got.Mermaid)
		}
	}
	// つながり: web → api → db、Ingress → Service → Deployment、aws_instance → aws_db_instance。
	id := func(label string) string {
		t.Helper()
		for line := range strings.SplitSeq(got.Mermaid, "\n") {
			if strings.Contains(line, `"`+label) {
				return strings.TrimSpace(line[:strings.IndexAny(line, "[({")])
			}
		}
		t.Fatalf("%s の部品が無い", label)
		return ""
	}
	for _, e := range [][2]string{
		{"web<br/>", "api"}, {"api", "db<br/>postgres"}, {"api", "cache<br/>"},
		{"front<br/>Ingress", "shop<br/>Service"}, {"shop<br/>Service", "shop<br/>Deployment"},
		{"app<br/>aws_instance", "main<br/>aws_db_instance"}, {"app<br/>aws_instance", "jobs<br/>"},
	} {
		if want := "    " + id(e[0]) + " --> " + id(e[1]); !strings.Contains(got.Mermaid+"\n", want+"\n") {
			t.Errorf("つながり %s → %s（%q）が無い\n%s", e[0], e[1], want, got.Mermaid)
		}
	}
}

// IaC が無ければソース（依存関係のファイル）から作り、注意書きを付ける。
func TestGenerateFromSource(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/go.mod":                      "module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/jackc/pgx/v5 v5.6.0\n\tgithub.com/redis/go-redis/v9 v9.5.0\n)\n",
		"u1/worker/requirements.txt":     "boto3==1.34\npika>=1.3\n",
		"u1/worker/requirements-dev.txt": "pytest\n",
		"u1/node_modules/x/package.json": `{"dependencies":{"mongodb":"1"}}`,
		"u1/main.go":                     "package main\n",
		"u1/.github/workflows/ci.yml":    "name: ci\n",
		"u1/docs/readme.txt":             "mysql を使う予定",
	})
	got, err := Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != OriginSource || !got.Inferred {
		t.Fatalf("origin = %s, inferred = %v", got.Origin, got.Inferred)
	}
	if !strings.HasPrefix(got.Mermaid, "%% 注意: "+clean(InferredNote, 200)) {
		t.Fatalf("注意書きが先頭に無い\n%s", got.Mermaid)
	}
	if _, err := Normalize(got.Mermaid); err != nil {
		t.Fatalf("作った図が検証を通らない: %v", err)
	}
	for _, want := range []string{
		`["アプリ<br/>Go"]`, `["worker<br/>Python"]`, `(["利用者・外部"])`,
		`[("PostgreSQL")]`, `[("Redis")]`, `[["RabbitMQ"]]`, `("AWS のサービス")`,
	} {
		if !strings.Contains(got.Mermaid, want) {
			t.Errorf("図に %s が無い\n%s", want, got.Mermaid)
		}
	}
	for _, notWant := range []string{"MongoDB", "MySQL"} {
		if strings.Contains(got.Mermaid, notWant) {
			t.Errorf("図に %s が出ている\n%s", notWant, got.Mermaid)
		}
	}
	if n := strings.Count(got.Mermaid, "worker<br/>Python"); n != 1 {
		t.Errorf("同じディレクトリのアプリが %d 個ある", n)
	}
}

func TestGenerateNothingFound(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"空":           {},
		"関係するファイルが無い": {"u1/main.c": "int main(void) { return 0; }\n", "u1/README.md": "# x\n"},
		"IaC だが部品が無い": {"u1/main.tf": "resource \"aws_iam_role\" \"r\" {}\n", "u1/ci.yaml": "name: ci\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Generate(t.Context(), writeTree(t, files)); !errors.Is(err, ErrNothingFound) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// リポジトリから拾った文字列は、Mermaid や HTML で意味を持つ文字を除いてから図に入れる。
func TestGenerateSanitizesLabels(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/compose.yaml": "services:\n  web:\n    image: 'x\"]; click n0 call alert(1) %% <script>#quot;'\n    ports:\n      - \"80\\\"|x:80\"\n",
	})
	got, err := Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	body := got.Mermaid[strings.Index(got.Mermaid, "flowchart"):]
	for _, bad := range []string{"<script", "#quot", `x"]`, "%%", ";", "|x"} {
		if strings.Contains(body, bad) {
			t.Errorf("図に %q が残っている\n%s", bad, got.Mermaid)
		}
	}
	// ラベルは必ず引用符で囲まれ、その中に引用符が無い。
	for line := range strings.SplitSeq(body, "\n") {
		if n := strings.Count(line, `"`); n != 0 && n != 2 {
			t.Errorf("引用符の数が不正: %s", line)
		}
	}
}

// 部品が多すぎるときは上限で打ち切り、省いた数を図に書く。
func TestGraphLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("services:\n")
	for i := range maxNodes + 5 {
		b.WriteString("  s" + strings.Repeat("x", i) + ":\n    image: app\n")
	}
	got, err := Generate(t.Context(), writeTree(t, map[string]string{"compose.yml": b.String()}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Mermaid, `more["ほか 5 件は省略"]`) {
		t.Fatalf("省いた数が無い\n%s", got.Mermaid)
	}
}

func TestDocument(t *testing.T) {
	at := time.Date(2026, 11, 11, 3, 4, 0, 0, time.UTC)
	plain := string(Document("flowchart LR\n  a --> b", "IaC から作成", "", NoteFor(OriginIaC, false), at))
	if !strings.Contains(plain, "```mermaid\nflowchart LR\n  a --> b\n```\n") || strings.Contains(plain, "注意") {
		t.Fatalf("plain = %s", plain)
	}
	inferred := string(Document("flowchart LR\n  a --> b", "ソースから推定して作成", "", NoteFor(OriginSource, true), at))
	if !strings.Contains(inferred, "> 注意: "+InferredNote) {
		t.Fatalf("注意書きが無い: %s", inferred)
	}
	repo := string(Document("graph TD\n a-->b", "リポジトリにあった図", "u1/docs/a`b\n# x.md", "", at))
	if !strings.Contains(repo, "（`u1/docs/ab# x.md`）") {
		t.Fatalf("パスが整えられていない: %s", repo)
	}
}
