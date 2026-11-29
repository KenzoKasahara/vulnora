package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// Issue #144: DB に無いプロジェクトのフォルダーが残っていれば起動を止め、残っていたフォルダーには触れない。
func TestCheckOrphanProjectDirs(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.CreateProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := checkOrphanProjectDirs(ctx, st, ws); err != nil {
		t.Fatalf("DB とそろっているのに止まった: %v", err)
	}

	for _, id := range []int64{p.ID + 10, p.ID + 2} {
		if err := ws.EnsureProject(id); err != nil {
			t.Fatal(err)
		}
	}
	err = checkOrphanProjectDirs(ctx, st, ws)
	if err == nil {
		t.Fatal("残ったフォルダーがあるのに起動を止めない")
	}
	if want := ": " + strconv.FormatInt(p.ID+2, 10) + ", " + strconv.FormatInt(p.ID+10, 10) + "（"; !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q を含む", err, want)
	}
	if _, err := os.Stat(ws.ProjectDir(p.ID + 10)); err != nil {
		t.Fatalf("残っていたフォルダーを消した: %v", err)
	}
}
