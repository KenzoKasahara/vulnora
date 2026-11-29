package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// 再照合で元のスキャンの SBOM を写すときも、通常のファイルで上限までのものだけを写す（Issue #163）。
func TestPrepareSBOMRecheckReadsOnlyRegularFile(t *testing.T) {
	old := maxSBOMBytes
	maxSBOMBytes = 8
	t.Cleanup(func() { maxSBOMBytes = old })

	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{WS: ws}
	baseID := int64(1)
	src := sc.SBOMPath(1, baseID)
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
		t.Fatal(err)
	}
	run := store.ScanRun{ProjectID: 1, Kind: store.KindRecheck, BaseRunID: &baseID}

	prepare := func(t *testing.T) (string, string) {
		t.Helper()
		toolOut := t.TempDir()
		msg, _ := sc.prepareSBOM(context.Background(), run, store.ScanTask{}, toolOut, Mounts{})
		return msg, filepath.Join(toolOut, SBOMFile)
	}
	reset := func(t *testing.T) {
		t.Helper()
		if err := os.RemoveAll(src); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("上限まで", func(t *testing.T) {
		reset(t)
		if err := os.WriteFile(src, []byte("12345678"), 0o600); err != nil {
			t.Fatal(err)
		}
		msg, dst := prepare(t)
		b, err := os.ReadFile(dst) //nolint:gosec // G304: dst はテストの一時ディレクトリの下の固定のファイル名
		if msg != "" || err != nil || string(b) != "12345678" {
			t.Fatalf("msg = %q, dst = %q, %v", msg, b, err)
		}
	})
	t.Run("上限を超える", func(t *testing.T) {
		reset(t)
		if err := os.WriteFile(src, []byte("123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
		msg, dst := prepare(t)
		if msg == "" {
			t.Fatal("上限を超える SBOM を写した")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("写し先がある: %v", err)
		}
	})
	t.Run("シンボリックリンク", func(t *testing.T) {
		reset(t)
		target := filepath.Join(t.TempDir(), "other.json")
		if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, src); err != nil {
			t.Skipf("シンボリックリンクを作れない環境: %v", err)
		}
		msg, dst := prepare(t)
		if msg == "" {
			t.Fatal("シンボリックリンクの先を写した")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("写し先がある: %v", err)
		}
	})
}

// SBOM の読み込み（ダウンロードと SPDX への変換の元）も、上限を超えるものは読まない。
func TestReadRegularLimit(t *testing.T) {
	old := maxSBOMBytes
	maxSBOMBytes = 8
	t.Cleanup(func() { maxSBOMBytes = old })
	dir := t.TempDir()
	p := filepath.Join(dir, "sbom.json")
	if err := os.WriteFile(p, []byte("123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(p); err == nil {
		t.Fatal("上限を超える SBOM を読んだ")
	}
	if _, err := readRegular(filepath.Join(dir, "none.json")); !errors.Is(err, ErrSBOMNotFound) {
		t.Fatalf("無いファイル: %v", err)
	}
}

// 元の SBOM がシンボリックリンクなら、再照合を受け付けない（Issue #163）。
func TestRecheckRejectsSymlinkSBOM(t *testing.T) {
	ctx := context.Background()
	sc, st, _ := newScanner(t, &fakeRunner{})
	id, err := st.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "trivy", Category: CategorySCA, Image: "img"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScanRun(ctx, id, store.StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetScanRunSBOM(ctx, id); err != nil {
		t.Fatal(err)
	}
	src := sc.SBOMPath(1, id)
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, src); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, store.ErrNoSBOM) {
		t.Fatalf("err = %v", err)
	}
}
