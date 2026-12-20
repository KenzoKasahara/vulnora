package main

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// checkOrphanProjectDirs は、DB に無いプロジェクトのフォルダーがデータ保存先に残っていれば、起動を止めるエラーを返す（Issue #144）。
//
// DB を作り直したあと（#142 で SQLite から PostgreSQL に替えたときなど）に前のデータ保存先を使うと、プロジェクトの番号が
// 振り直されて古いフォルダーとぶつかる。そのまま動かすと、古いアップロード（別のプロジェクトのコード）が新しいプロジェクトの
// スキャンに混ざる。中身は顧客のコードかもしれないので、勝手には消さず、片付けてもらう。
func checkOrphanProjectDirs(ctx context.Context, st *store.Store, ws *workspace.Workspace) error {
	onDisk, err := ws.ProjectDirIDs()
	if err != nil {
		return fmt.Errorf("read projects dir: %w", err)
	}
	inDB, err := st.ProjectIDs(ctx)
	if err != nil {
		return err
	}
	var orphans []int64
	for _, id := range onDisk {
		if !inDB[id] {
			orphans = append(orphans, id)
		}
	}
	if len(orphans) == 0 {
		return nil
	}
	slices.Sort(orphans)
	names := make([]string, len(orphans))
	for i, id := range orphans {
		names[i] = strconv.FormatInt(id, 10)
	}
	return fmt.Errorf("データ保存先に、DB に無いプロジェクトのフォルダーが残っています: %s（%s の下）。"+
		"前の版のデータか、削除の途中で残ったものです。新しいプロジェクトと番号がぶつかり、古いファイルがスキャンに混ざるため起動しません。"+
		"要るものは別の場所に移し、要らなければ消してから起動し直してください（docs/usage.md「以前の版から更新したとき」）",
		strings.Join(names, ", "), filepath.Join(ws.Root, "projects"))
}
