package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
)

// スキャンが終わると、プロジェクトの新しい 20 件より古いスキャンを、検出結果と生出力ごと消す（Issue #115）。
// 検出のステータス（管理情報）は消えずに引き継ぐ。消したことは監査ログに残す。
func TestPruneOldScansOnFinish(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{"semgrep": retrySemgrep, "trivy": retryTrivy, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`}}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	if err := os.WriteFile(filepath.Join(ws.UploadSourceDir(1, 1), "a.py"), []byte("import os\nos.system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const runs = store.ScanRetention + 2
	ids := make([]int64, 0, runs)
	for i := range runs {
		id, err := sc.Enqueue(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		sc.execute(ctx, id)
		ids = append(ids, id)
		if i == 0 {
			// 最初のスキャンの検出にステータスを付ける。スキャンを消しても残ることを、あとで確かめる。
			fs, _, err := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
			if err != nil || len(fs) == 0 || fs[0].Track == nil {
				t.Fatalf("最初のスキャンの検出: %v, %v", fs, err)
			}
			if _, _, err := st.UpdateTrack(ctx, fs[0].Track.ID, store.TrackInput{Status: store.TrackInProgress}); err != nil {
				t.Fatal(err)
			}
		}
	}

	_, total, err := st.ListScanRuns(ctx, 1, 0, 100)
	if err != nil || total != store.ScanRetention {
		t.Fatalf("残ったスキャン = %d, err = %v", total, err)
	}
	for i, id := range ids {
		_, err := st.GetScanRun(ctx, id)
		_, statErr := os.Stat(ws.RunDir(1, id))
		if i < 2 {
			if !errors.Is(err, store.ErrNotFound) || !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("古いスキャン #%d が残っている: err = %v, dir = %v", id, err, statErr)
			}
			continue
		}
		if err != nil || statErr != nil {
			t.Errorf("新しいスキャン #%d が消えた: err = %v, dir = %v", id, err, statErr)
		}
	}

	// 最新のスキャンでも、最初に付けたステータスが引き継がれている。
	fs, _, err := st.ListFindings(ctx, ids[len(ids)-1], store.FindingFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	inProgress := 0
	for _, f := range fs {
		if f.Track != nil && f.Track.Status == store.TrackInProgress {
			inProgress++
		}
	}
	if inProgress != 1 {
		t.Errorf("引き継いだステータス = %d 件", inProgress)
	}

	// 消すたびに、監査ログに1件残す（21件目と22件目が終わったとき）。
	db := storetest.RawDB(t, st)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'scan.prune' AND target_id = 1`).Scan(&n); err != nil || n != 2 {
		t.Errorf("監査ログ = %d, err = %v", n, err)
	}
}
