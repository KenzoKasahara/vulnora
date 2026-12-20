package diagram

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
)

// stopAfter は、Err を n 回呼ばれるまでは nil を返し、そのあとは context.Canceled を返す。呼ばれた回数を calls に数える。
type stopAfter struct {
	context.Context
	n     int
	calls int
}

func (c *stopAfter) Err() error {
	c.calls++
	if c.n > 0 {
		c.n--
		return nil
	}
	return context.Canceled
}

// walkEntries は、root の下をたどったときの要素の数（root 自身を含む）を返す。
func walkEntries(t *testing.T, root string) int {
	t.Helper()
	n := 0
	if err := fs.WalkDir(os.DirFS(root), ".", func(string, fs.DirEntry, error) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// checkCanceled は、run が ctx を確かめる回数が want 回であることと、どの回で ctx が終わっても
// 打ち切って ctx のエラーを返すことを確かめる。run は、打ち切ったら結果を返さないこと（ok=false）も返す。
func checkCanceled(t *testing.T, want int, run func(ctx context.Context) (empty bool, err error)) {
	t.Helper()
	probe := &stopAfter{Context: t.Context(), n: 1 << 30}
	if _, err := run(probe); err != nil {
		t.Fatalf("前提: %v", err)
	}
	// 回数で、確かめる場所が欠けていないことを確かめる（たどる要素ごとと、読むファイルごと）。
	if probe.calls != want {
		t.Fatalf("ctx を確かめた回数 = %d、want %d", probe.calls, want)
	}
	for n := range want {
		empty, err := run(&stopAfter{Context: t.Context(), n: n})
		if !errors.Is(err, context.Canceled) || !empty {
			t.Fatalf("%d 回目で終わったのに打ち切らない: %v", n+1, err)
		}
	}
}

// Issue #404、#406: ctx が終わったら、たどる途中やファイルを読む前に打ち切り、ctx のエラーを返す（図は返さない）。
func TestGenerateCanceled(t *testing.T) {
	generate := func(root string) func(ctx context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			got, err := Generate(ctx, root)
			return got.Mermaid == "", err
		}
	}
	root := writeTree(t, map[string]string{
		"u1/docker-compose.yml": composeSample,
		"u1/k8s/app.yaml":       k8sSample,
		"u1/infra/main.tf":      tfSample,
		"u1/package.json":       `{"dependencies":{"express":"4.0.0","mysql2":"3.0.0"}}`,
	})
	// 始める前の1回、たどる要素ごと、読むファイルごと（compose 1回、Kubernetes 3段階、Terraform 2段階）。
	checkCanceled(t, 1+walkEntries(t, root)+1+3+2, generate(root))

	// IaC が無く、依存関係のファイルから推定する場合も、ファイルを読むたびに確かめる。
	src := writeTree(t, map[string]string{
		"u1/a/package.json": `{"dependencies":{"express":"4.0.0","pg":"8.0.0"}}`,
		"u1/b/package.json": `{"dependencies":{"express":"4.0.0","redis":"4.0.0"}}`,
	})
	checkCanceled(t, 1+walkEntries(t, src)+2, generate(src))
}

// Issue #406: 構成図の候補の探索も、たどる途中やファイルを読む前に打ち切る（候補は返さない）。
func TestFindCandidatesCanceled(t *testing.T) {
	root := writeTree(t, map[string]string{
		"u1/README.md":       "# 構成\n\n```mermaid\nflowchart TD\n  lb --> app\n```\n",
		"u1/docs/arch.md":    "```mermaid\nflowchart TD\n  app --> db\n```\n",
		"u1/docs/notes.txt":  "not markdown",
		"u1/node_modules/x/": "",
	})
	// 始める前の1回、たどる要素ごと（node_modules の中には入らない）、読む Markdown ごと（2つ）。
	want := 1 + walkEntries(t, root) - 1 + 2
	checkCanceled(t, want, func(ctx context.Context) (bool, error) {
		got, err := FindCandidates(ctx, root)
		return len(got) == 0, err
	})
}
