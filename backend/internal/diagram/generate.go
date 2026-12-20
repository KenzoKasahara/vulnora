package diagram

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
)

// 作成した図の入手元。store.DiagramOrigin* と同じ値。
const (
	OriginIaC    = "iac"
	OriginSource = "source"
)

// 図に添える注意書き。
const (
	// InferredNote はソースから推定して作った図に添える注意書き。
	InferredNote = "この構成図はソース（依存関係のファイル）からの推定で、不完全な可能性があります。"
	// IaCNote は IaC から作った図に添える説明。
	IaCNote = "この構成図は IaC（Docker Compose、Kubernetes、Terraform）から機械的に作成したものです。"
)

// NoteFor は、入手元と推定かどうかから、図に添える注意書きを返す。無ければ空。
func NoteFor(origin string, inferred bool) string {
	switch {
	case origin == OriginImage:
		return ImageNote
	case inferred:
		return InferredNote
	}
	return ""
}

// ErrNothingFound は、構成を読み取れるファイルが見つからなかったことを表す。
var ErrNothingFound = errors.New("構成を読み取れるファイル（Docker Compose、Kubernetes、Terraform、依存関係のファイル）が見つかりませんでした")

// Generated は作成した構成図。
type Generated struct {
	Mermaid string
	Origin  string
	// Inferred はソースからの推定なら true。
	Inferred bool
}

// Generate は dir の下の IaC（Docker Compose、Kubernetes、Terraform）から構成図を作る。
// dir はプロジェクトのスキャン対象のルートで、直下にアップロードごとのディレクトリ（u<ID>）が並ぶ。
// IaC から部品を1つも拾えなければ、依存関係のファイルから推定して作り、注意書きを付ける。
// どちらからも拾えなければ ErrNothingFound を返す。
// ctx が終わったら（要求を送った側が接続を切ったら）、たどる途中やファイルを読む前に打ち切り、ctx のエラーを返す（Issue #404、#406）。
func Generate(ctx context.Context, dir string) (Generated, error) {
	t, closeTree, err := openTree(ctx, dir)
	if err != nil {
		return Generated{}, err
	}
	defer closeTree()
	// read は、ctx が終わっていればファイルを読まない。終わったことは stopped に残し、段階のあとで確かめる。
	var stopped error
	read := func(p string) (string, bool) {
		if stopped == nil {
			stopped = ctx.Err()
		}
		if stopped != nil {
			return "", false
		}
		return t.read(p)
	}

	g := newGraph()
	for _, p := range t.compose {
		if body, ok := read(p); ok {
			addCompose(g, parseCompose(body))
		}
	}
	// Kubernetes と Terraform は、ほかのファイルの部品を参照するので、全部品を足してからつなぐ。
	// 全ファイルの読み取り結果をためると、細工したファイルで数 GB を使いうるので、段階ごとにファイルを読み直す（Issue #360）。
	// 足す順は、全ファイルを読んでからまとめて足していたときと同じなので、できる図も同じ。
	for _, step := range []func(*graph, []k8sObject){addK8sWorkloads, addK8sServices, addK8sIngresses} {
		for _, p := range t.yaml {
			if body, ok := read(p); ok && strings.Contains(body, "apiVersion:") {
				step(g, parseK8s(body))
			}
		}
	}
	for _, step := range []func(*graph, []tfResource){addTerraformResources, addTerraformRefs} {
		for _, p := range t.tf {
			if body, ok := read(p); ok {
				step(g, parseTerraform(body))
			}
		}
	}
	if stopped != nil {
		return Generated{}, stopped
	}
	if g.components() > 0 {
		return Generated{Mermaid: g.render(IaCNote), Origin: OriginIaC}, nil
	}

	g = newGraph()
	addSource(g, t, read)
	if stopped != nil {
		return Generated{}, stopped
	}
	if g.components() > 0 {
		return Generated{Mermaid: g.render("注意: " + InferredNote), Origin: OriginSource, Inferred: true}, nil
	}
	return Generated{}, ErrNothingFound
}

// Document はダウンロード用の Markdown を返す。利用者が自分でリポジトリに置けるよう、Mermaid のコードブロックにする。
// originLabel は入手元の呼び名、sourcePath はリポジトリにあった図のパス（無ければ空）、note は添える注意書き（無ければ空）。
func Document(mermaid, originLabel, sourcePath, note string, updatedAt time.Time) []byte {
	var b strings.Builder
	b.WriteString("# システム構成図\n\n")
	b.WriteString("- 入手元: " + originLabel)
	if sourcePath != "" {
		// パスはリポジトリから来た文字列なので、Markdown を壊す文字（制御文字、バッククォート）を除く。
		safe := strings.Map(func(c rune) rune {
			if c == '`' || unicode.IsControl(c) {
				return -1
			}
			return c
		}, sourcePath)
		b.WriteString("（`" + safe + "`）")
	}
	b.WriteString("\n- 更新日時: " + updatedAt.Local().Format("2006-01-02 15:04") + "\n")
	if note != "" {
		b.WriteString("\n> 注意: " + note + "\n")
	}
	b.WriteString("\n```mermaid\n" + mermaid + "\n```\n")
	return []byte(b.String())
}
