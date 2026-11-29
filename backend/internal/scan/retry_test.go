package scan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

const (
	retrySemgrep = `{"results":[{"check_id":"x.y","path":"/src/u1/a.py","start":{"line":2},"end":{"line":2},"extra":{"message":"m","severity":"WARNING"}}]}`
	retryTrivy   = `{"Results":[{"Target":"u1/package-lock.json","Vulnerabilities":[
		{"VulnerabilityID":"CVE-2099-0002","PkgName":"b","InstalledVersion":"1","Severity":"MEDIUM","Title":"t"}]}]}`
)

// creates は fakeRunner が作ったコンテナを、ツールごとに数える。
func creates(r *fakeRunner) map[string]int {
	n := map[string]int{}
	for _, tool := range r.created {
		n[tool]++
	}
	return n
}

func taskOf(t *testing.T, run store.ScanRun, tool string) store.ScanTask {
	t.Helper()
	for _, task := range run.Tasks {
		if task.Tool == tool {
			return task
		}
	}
	t.Fatalf("タスクが無い: %s", tool)
	return store.ScanTask{}
}

// 再実行では、失敗したツールだけを動かす。成功したツールの検出結果と、付けたステータスは変えない（Issue #54）。
func TestRetryRunsOnlyFailedTools(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{
		outputs: map[string]string{"semgrep": retrySemgrep, "trivy": retryTrivy, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`},
		exit:    map[string]int{"trivy": 1},
	}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	if err := os.WriteFile(filepath.Join(ws.UploadSourceDir(1, 1), "a.py"), []byte("import os\nos.system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)

	id, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	run, _ := st.GetScanRun(ctx, id)
	if run.Status != store.StatusPartial || taskOf(t, run, "trivy").Status != store.StatusFailed || taskOf(t, run, "trivy").Attempt != 1 {
		t.Fatalf("1回目: %s %+v", run.Status, run.Tasks)
	}
	firstStarted, firstFinished := run.StartedAt, run.FinishedAt
	before, total, _ := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
	if total != 1 || before[0].Tool != "semgrep" || before[0].Track == nil {
		t.Fatalf("1回目の検出 = %+v", before)
	}
	// 成功したツールの検出にステータスを付けておく。
	if _, _, err := st.UpdateTrack(ctx, before[0].Track.ID, store.TrackInput{Status: store.TrackInProgress, Note: "対応中"}); err != nil {
		t.Fatal(err)
	}

	// 失敗の原因が直ったとして、再実行する。
	r.exit = nil
	n, err := sc.Retry(ctx, id)
	if err != nil || n != 1 {
		t.Fatalf("Retry = %d, err = %v", n, err)
	}
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusQueued || run.Error != "" || run.FinishedAt != nil {
		t.Fatalf("受付の直後: %s %q %v", run.Status, run.Error, run.FinishedAt)
	}
	if task := taskOf(t, run, "trivy"); task.Status != store.StatusQueued || task.Attempt != 2 || task.Error != "" || task.ExitCode != nil {
		t.Fatalf("戻したタスク = %+v", task)
	}
	if task := taskOf(t, run, "semgrep"); task.Status != store.StatusSucceeded || task.Attempt != 1 {
		t.Fatalf("成功済みのタスク = %+v", task)
	}
	// 待機中のスキャンとして数えるので、二重に受け付けない。
	if _, err := sc.Retry(ctx, id); !errors.Is(err, ErrScanActive) {
		t.Fatalf("二重の再実行: %v", err)
	}
	if _, err := sc.Enqueue(ctx, 1); !errors.Is(err, ErrScanActive) {
		t.Fatalf("再実行中のスキャン: %v", err)
	}

	sc.execute(ctx, id)
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || run.Error != "" {
		t.Fatalf("再実行後: %s %q %+v", run.Status, run.Error, run.Tasks)
	}
	// 最初の開始時刻は残し、終了時刻は更新する。
	if run.StartedAt == nil || !run.StartedAt.Equal(*firstStarted) || run.FinishedAt == nil || run.FinishedAt.Before(*firstFinished) {
		t.Fatalf("時刻: started %v（1回目 %v）、finished %v", run.StartedAt, firstStarted, run.FinishedAt)
	}
	// コンテナを作り直したのは trivy だけ。trivy は SBOM の作成と照合の2段階（Issue #76）なので、
	// 1回目は SBOM の作成で失敗して1つ、再実行で2つ。
	if got := creates(r); got["trivy"] != 3 || got["semgrep"] != 1 || got["gitleaks"] != 1 || got["checkov"] != 1 {
		t.Fatalf("コンテナの作成 = %v", got)
	}

	after, total, _ := st.ListFindings(ctx, id, store.FindingFilter{Limit: 10})
	if total != 2 {
		t.Fatalf("再実行後の検出 = %d 件", total)
	}
	for _, f := range after {
		switch f.Tool {
		case "semgrep":
			// 検出結果は同じ行のままで、ステータスも変わらない。
			if f.ID != before[0].ID || f.Track == nil || f.Track.Status != store.TrackInProgress || f.Track.Note != "対応中" {
				t.Errorf("成功済みのツールの検出が変わった: id %d（前 %d）、track %+v", f.ID, before[0].ID, f.Track)
			}
		case "trivy":
			// 再実行のツールにも EPSS の加点が効く（Medium の P2 → P1）。
			if f.Priority != 1 || f.PriorityBoost != intel.BoostEPSS {
				t.Errorf("trivy の検出 = P%d boost %q", f.Priority, f.PriorityBoost)
			}
		}
	}
	if run.EPSSDate != "2026-11-11" || run.Counts.Total != 2 {
		t.Fatalf("run = %+v", run)
	}

	// すべて成功したスキャンは再実行できない。
	if _, err := sc.Retry(ctx, id); !errors.Is(err, store.ErrNothingToRetry) {
		t.Fatalf("成功したスキャンの再実行: %v", err)
	}
	if _, err := sc.Retry(ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("無いスキャン: %v", err)
	}
}

// 再実行でも失敗したら、一部失敗のまま。前回の出力ファイルを今回の結果として読まない。
func TestRetryFailsAgain(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{
		outputs: map[string]string{"semgrep": retrySemgrep, "trivy": `{"Results":[]}`, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`},
		exit:    map[string]int{"semgrep": 2},
	}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	id, _ := sc.Enqueue(ctx, 1)
	sc.execute(ctx, id)

	// 2回目は結果ファイルを書かずに成功の終了コードを返す。1回目のファイルが残っていれば、それを読んでしまう。
	delete(r.outputs, "semgrep")
	r.exit = nil
	if _, err := sc.Retry(ctx, id); err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	run, _ := st.GetScanRun(ctx, id)
	task := taskOf(t, run, "semgrep")
	if run.Status != store.StatusPartial || task.Status != store.StatusFailed || task.Attempt != 2 || task.Error != "結果ファイルを読めません" {
		t.Fatalf("再実行後: %s、semgrep = %+v", run.Status, task)
	}
	if run.Counts.Total != 0 {
		t.Fatalf("前回の出力を読んだ: %d 件", run.Counts.Total)
	}
	// もう一度、再実行できる。
	r.outputs["semgrep"] = retrySemgrep
	if n, err := sc.Retry(ctx, id); err != nil || n != 1 {
		t.Fatalf("3回目: %d, %v", n, err)
	}
	sc.execute(ctx, id)
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || taskOf(t, run, "semgrep").Attempt != 3 || run.Counts.Total != 1 {
		t.Fatalf("3回目の後: %s %+v", run.Status, run.Tasks)
	}
}

// スキャンのあとにソースが変わっていたら、再実行を断る。1つのスキャンに、違うソースの結果を混ぜないため。
func TestRetryRejectsChangedSource(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		change func(t *testing.T, sc *Scanner, runID int64)
		want   error
	}{
		{"アップロードを追加した", func(t *testing.T, sc *Scanner, _ int64) {
			if err := os.MkdirAll(sc.WS.UploadSourceDir(1, 2), 0o700); err != nil {
				t.Fatal(err)
			}
		}, ErrSourceChanged},
		{"アップロードを置き換えた", func(t *testing.T, sc *Scanner, _ int64) {
			if err := os.Rename(sc.WS.UploadSourceDir(1, 1), sc.WS.UploadSourceDir(1, 2)); err != nil {
				t.Fatal(err)
			}
		}, ErrSourceChanged},
		{"アップロードを削除した", func(t *testing.T, sc *Scanner, _ int64) {
			if err := os.RemoveAll(sc.WS.UploadSourceDir(1, 1)); err != nil {
				t.Fatal(err)
			}
		}, ErrSourceChanged},
		{"変わっていない", func(*testing.T, *Scanner, int64) {}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{outputs: map[string]string{"semgrep": retrySemgrep, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`}}
			sc, st, _ := newScanner(t, r) // Trivy の DB が無いので、trivy だけ失敗する
			id, _ := sc.Enqueue(ctx, 1)
			sc.execute(ctx, id)
			tt.change(t, sc, id)
			_, err := sc.Retry(ctx, id)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want != nil {
				// 断ったときは、スキャンもタスクも変えない。
				run, _ := st.GetScanRun(ctx, id)
				if run.Status != store.StatusPartial || taskOf(t, run, "trivy").Status != store.StatusFailed || taskOf(t, run, "trivy").Attempt != 1 {
					t.Fatalf("断ったのに変わった: %s %+v", run.Status, run.Tasks)
				}
			}
		})
	}

	// 対象のソースを記録していない（この機能より前の）スキャンは、再実行できない。
	t.Run("記録の無いスキャン", func(t *testing.T) {
		sc, st, _ := newScanner(t, &fakeRunner{})
		id, err := st.CreateScanRun(ctx, 1, []store.NewTask{{Tool: "trivy", Category: CategorySCA, Image: "x"}})
		if err != nil {
			t.Fatal(err)
		}
		sc.execute(ctx, id)
		if _, err := sc.Retry(ctx, id); !errors.Is(err, ErrSourceUnknown) {
			t.Fatalf("err = %v", err)
		}
	})
}

// アプリの再起動で中断したスキャンも、再実行できる。保存の直後に中断して残った検出結果は、重複させない。
func TestRetryInterruptedScan(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{"semgrep": retrySemgrep, "trivy": `{"Results":[]}`, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`}}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	id, _ := sc.Enqueue(ctx, 1)
	// semgrep が検出結果を保存した直後、タスクを終える前に止まった状態を作る。
	if err := st.StartScanRun(ctx, id); err != nil {
		t.Fatal(err)
	}
	run, _ := st.GetScanRun(ctx, id)
	if err := st.StartScanTask(ctx, taskOf(t, run, "semgrep").ID); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertFindings(ctx, []store.Finding{{ScanRunID: id, ProjectID: 1, Tool: "semgrep", Category: CategorySAST, RuleID: "x.y", Title: "t", Severity: SevMedium, Priority: 2}}); err != nil {
		t.Fatal(err)
	}
	if n, err := st.FailInterruptedScans(ctx); err != nil || n != 1 {
		t.Fatalf("FailInterruptedScans = %d, %v", n, err)
	}

	if n, err := sc.Retry(ctx, id); err != nil || n != 4 {
		t.Fatalf("Retry = %d, err = %v", n, err)
	}
	sc.execute(ctx, id)
	run, _ = st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || run.Counts.Total != 1 {
		t.Fatalf("再実行後: %s、%d 件（重複していれば 2 件）", run.Status, run.Counts.Total)
	}
}

// SCA のツールが成功済みなら、あとの再実行で、スキャンに残した EPSS・KEV のデータの版と閾値を書き換えない。
func TestRetryKeepsIntelRecord(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{
		outputs: map[string]string{"semgrep": retrySemgrep, "trivy": retryTrivy, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`},
		exit:    map[string]int{"semgrep": 2},
	}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	writeIntel(t, ws.IntelDir(), boostEPSS, boostKEV)
	id, _ := sc.Enqueue(ctx, 1)
	sc.execute(ctx, id)

	// 再実行の前に、データと閾値が変わった。
	writeIntel(t, ws.IntelDir(), "#score_date:2026-12-01T00:00:00Z\ncve,epss,percentile\nCVE-2099-0002,0.01,0.1\n", `{"catalogVersion":"2026.12.01","vulnerabilities":[{"cveID":"CVE-2099-0009"}]}`)
	if err := sc.SetEPSSThreshold(ctx, 0.9); err != nil {
		t.Fatal(err)
	}
	r.exit = nil
	if _, err := sc.Retry(ctx, id); err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	run, _ := st.GetScanRun(ctx, id)
	if run.Status != store.StatusSucceeded || run.EPSSDate != "2026-11-11" || run.KEVVersion != "2026.11.10" || run.EPSSThreshold == nil || *run.EPSSThreshold != intel.DefaultEPSSThreshold {
		t.Fatalf("記録が変わった: %s %q %q %v", run.Status, run.EPSSDate, run.KEVVersion, run.EPSSThreshold)
	}
}

// 結果ファイルが上限を超えたら、そのツールだけを失敗にし、ほかのツールは続ける（Issue #156）。
func TestResultFileTooLarge(t *testing.T) {
	old := maxResultBytes
	maxResultBytes = int64(len(retrySemgrep)) - 1
	t.Cleanup(func() { maxResultBytes = old })

	ctx := context.Background()
	r := &fakeRunner{
		outputs: map[string]string{"semgrep": retrySemgrep, "trivy": `{"Results":[]}`, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`},
	}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	id, _ := sc.Enqueue(ctx, 1)
	sc.execute(ctx, id)
	run, _ := st.GetScanRun(ctx, id)
	task := taskOf(t, run, "semgrep")
	if run.Status != store.StatusPartial || task.Status != store.StatusFailed || !strings.Contains(task.Error, "結果ファイルが大きすぎます") {
		t.Fatalf("run = %s、semgrep = %+v", run.Status, task)
	}
	for _, name := range []string{"trivy", "gitleaks", "checkov"} {
		if got := taskOf(t, run, name); got.Status != store.StatusSucceeded {
			t.Errorf("%s = %+v", name, got)
		}
	}
}

func TestReadResultFile(t *testing.T) {
	old := maxResultBytes
	maxResultBytes = 8
	t.Cleanup(func() { maxResultBytes = old })
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if b, err := readResultFile(write("ok.json", "12345678")); err != nil || string(b) != "12345678" {
		t.Fatalf("上限ちょうど: %q, %v", b, err)
	}
	if _, err := readResultFile(write("big.json", "123456789")); !errors.Is(err, errFileTooLarge) {
		t.Fatalf("上限を超える: %v", err)
	}
	if _, err := readResultFile(filepath.Join(dir, "none.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("無いファイル: %v", err)
	}
	// 通常のファイルでないもの（ディレクトリ）は読まない。
	if err := os.Mkdir(filepath.Join(dir, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readResultFile(filepath.Join(dir, "dir.json")); err == nil {
		t.Fatal("ディレクトリを読んだ")
	}
	// ツールが結果ファイルの代わりにシンボリックリンクを置いても、リンク先を読まない。
	target := write("target.json", "secret")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("シンボリックリンクを作れない環境: %v", err)
	}
	if _, err := readResultFile(link); err == nil {
		t.Fatal("シンボリックリンクを読んだ")
	}
}
