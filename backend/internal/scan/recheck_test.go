package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 脆弱性 DB を更新したあとの照合の結果（新しい脆弱性が1件増えた）。
const recheckTrivy = `{"Results":[{"Target":"u1/package-lock.json","Vulnerabilities":[
	{"VulnerabilityID":"CVE-2099-0002","PkgName":"b","InstalledVersion":"1","Severity":"MEDIUM","Title":"t"},
	{"VulnerabilityID":"CVE-2099-0009","PkgName":"c","InstalledVersion":"2","Severity":"CRITICAL","Title":"new"}]}]}`

// SBOM の再照合（Issue #76）。コードを読み直さず、SCA だけを新しい脆弱性 DB で照合し直す。
// SAST などの結果と、付けたステータスは引き継ぐ。元のスキャンは書き換えない。
func TestRecheck(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{"semgrep": retrySemgrep, "trivy": retryTrivy, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`}}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	if err := os.WriteFile(filepath.Join(ws.UploadSourceDir(1, 1), "a.py"), []byte("import os\nos.system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// スキャンがまだ無ければ、再照合できない。
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, store.ErrNoSBOM) {
		t.Fatalf("スキャンなし: %v", err)
	}

	baseID, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, baseID)
	base, _ := st.GetScanRun(ctx, baseID)
	if base.Status != store.StatusSucceeded || base.Kind != store.KindScan || base.BaseRunID != nil || !base.HasSBOM {
		t.Fatalf("元のスキャン: %+v", base)
	}
	if _, err := os.Stat(filepath.Join(ws.RunDir(1, baseID), "trivy", SBOMFile)); err != nil {
		t.Fatalf("SBOM が残っていない: %v", err)
	}
	baseFindings, total, _ := st.ListFindings(ctx, baseID, store.FindingFilter{Limit: 10})
	if total != 2 {
		t.Fatalf("元のスキャンの検出 = %d", total)
	}
	// どちらの検出にもステータスを付けておく。
	for _, f := range baseFindings {
		if _, _, err := st.UpdateTrack(ctx, f.Track.ID, store.TrackInput{Status: store.TrackInProgress, Note: f.Tool}); err != nil {
			t.Fatal(err)
		}
	}

	// 脆弱性 DB が更新され、コードは消えたとする（再照合はコードを読まない）。
	r.outputs["trivy"] = recheckTrivy
	if err := os.RemoveAll(ws.SourceDir(1)); err != nil {
		t.Fatal(err)
	}
	id, err := sc.Recheck(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	run, _ := st.GetScanRun(ctx, id)
	if run.Status != store.StatusQueued || run.Kind != store.KindRecheck || run.BaseRunID == nil || *run.BaseRunID != baseID || run.HasSBOM {
		t.Fatalf("受付の直後: %+v", run)
	}
	if taskOf(t, run, "semgrep").Status != store.StatusSucceeded || taskOf(t, run, "trivy").Status != store.StatusQueued || len(run.Tasks) != 4 {
		t.Fatalf("タスク: %+v", run.Tasks)
	}
	// 待機中のスキャンとして数えるので、二重に受け付けない。
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, ErrScanActive) {
		t.Fatalf("二重の再照合: %v", err)
	}

	before := len(r.calls)
	sc.execute(ctx, id)
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || !run.HasSBOM {
		t.Fatalf("再照合後: %s %+v", run.Status, run.Tasks)
	}
	// 動かしたコンテナは SBOM の照合の1つだけ。SBOM は作り直さず、スキャン対象もマウントしない。
	var created [][]string
	for _, c := range r.calls[before:] {
		if c[0] == "create" {
			created = append(created, c)
		}
	}
	if len(created) != 1 || r.sbomRuns != 1 {
		t.Fatalf("コンテナの作成 = %d、SBOM の作成 = %d", len(created), r.sbomRuns)
	}
	if j := strings.Join(created[0], " "); !slices.Contains(created[0], "sbom") || strings.Contains(j, "target=/src") || !strings.Contains(j, "--network none") {
		t.Fatalf("照合のコンテナ: %s", j)
	}

	findings, total, _ := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
	if total != 3 {
		t.Fatalf("再照合後の検出 = %d", total)
	}
	var newCVE bool
	for _, f := range findings {
		switch {
		case f.Tool == "semgrep":
			// SAST の検出は元のスキャンから写したもの。別の行（新しい ID）で、ステータスは引き継ぐ。
			if slices.ContainsFunc(baseFindings, func(b store.Finding) bool { return b.ID == f.ID }) || f.Track == nil || f.Track.Note != "semgrep" {
				t.Errorf("写した検出: id %d track %+v", f.ID, f.Track)
			}
		case f.CVEID == "CVE-2099-0002" || f.RuleID == "CVE-2099-0002":
			if f.Track == nil || f.Track.Status != store.TrackInProgress || f.Track.Note != "trivy" {
				t.Errorf("前からある脆弱性のステータスを引き継いでいない: %+v", f.Track)
			}
		default:
			newCVE = true
			if f.Priority != 0 || f.Track == nil || f.Track.Status != store.TrackOpen {
				t.Errorf("新しい脆弱性: P%d track %+v", f.Priority, f.Track)
			}
		}
	}
	if !newCVE {
		t.Fatal("新しい脆弱性が出ていない")
	}

	// 元のスキャンは書き換えない。
	after, total, _ := st.ListFindings(ctx, baseID, store.FindingFilter{Limit: 10})
	if total != 2 || after[0].ID != baseFindings[0].ID || after[1].ID != baseFindings[1].ID {
		t.Fatalf("元のスキャンの検出が変わった: %d", total)
	}
	if b, _ := st.GetScanRun(ctx, baseID); b.Status != base.Status || b.FinishedAt == nil || !b.FinishedAt.Equal(*base.FinishedAt) {
		t.Fatalf("元のスキャンが変わった: %+v", b)
	}

	// 再照合したスキャンも、次の再照合の元にできる（SBOM を写してある）。
	id2, err := sc.Recheck(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	// 脆弱性 DB が無くて失敗しても、コードを読まないので、ソースが変わっていても再実行できる。
	r.exit = map[string]int{"trivy": 1}
	sc.execute(ctx, id2)
	run2, _ := st.GetScanRun(ctx, id2)
	if run2.Status != store.StatusPartial || *run2.BaseRunID != id || run2.HasSBOM {
		t.Fatalf("失敗した再照合: %s base %v", run2.Status, run2.BaseRunID)
	}
	// 失敗した再照合は、元にしない（最も新しい終わったスキャンに SBOM が無い）。
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, store.ErrNoSBOM) {
		t.Fatalf("失敗した再照合のあと: %v", err)
	}
	r.exit = nil
	if n, err := sc.Retry(ctx, id2); err != nil || n != 1 {
		t.Fatalf("再照合の再実行: %d %v", n, err)
	}
	sc.execute(ctx, id2)
	if run2, _ = st.GetScanRun(ctx, id2); run2.Status != store.StatusSucceeded || !run2.HasSBOM || run2.Counts.Total != 3 {
		t.Fatalf("再実行後: %s %+v", run2.Status, run2.Counts)
	}
}

// この機能より前のスキャン（SBOM が無い）は、再照合の元にできない。
func TestRecheckNeedsSBOM(t *testing.T) {
	ctx := context.Background()
	sc, st, _ := newScanner(t, &fakeRunner{})
	id, err := st.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "trivy", Category: CategorySCA, Image: "img"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScanRun(ctx, id, store.StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, store.ErrNoSBOM) {
		t.Fatalf("err = %v", err)
	}
	// 記録はあるのに SBOM のファイルが無いときも、受け付けない。
	if err := st.SetScanRunSBOM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Recheck(ctx, 1); !errors.Is(err, store.ErrNoSBOM) {
		t.Fatalf("ファイルなし: err = %v", err)
	}
}
