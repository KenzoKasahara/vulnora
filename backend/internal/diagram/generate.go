package diagram

import (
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
func Generate(dir string) (Generated, error) {
	t, closeTree, err := openTree(dir)
	if err != nil {
		return Generated{}, err
	}
	defer closeTree()

	g := newGraph()
	for _, p := range t.compose {
		if body, ok := t.read(p); ok {
			addCompose(g, parseCompose(body))
		}
	}
	var objects []k8sObject
	for _, p := range t.yaml {
		if body, ok := t.read(p); ok && strings.Contains(body, "apiVersion:") {
			objects = append(objects, parseK8s(body)...)
		}
	}
	addK8s(g, objects)
	var resources []tfResource
	for _, p := range t.tf {
		if body, ok := t.read(p); ok {
			resources = append(resources, parseTerraform(body)...)
		}
	}
	addTerraform(g, resources)
	if g.components() > 0 {
		return Generated{Mermaid: g.render(IaCNote), Origin: OriginIaC}, nil
	}

	g = newGraph()
	addSource(g, t)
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
