// Package web は画面（frontend/ のビルド成果物）をバイナリに埋め込む。
// frontend/ で npm run build を実行すると dist/app/ に出力される。
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS は画面のファイルを返す。まだビルドされていなければ nil。
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist/app")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}
