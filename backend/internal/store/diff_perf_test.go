package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
)

// Issue #253: 検出の多いスキャンどうしの差分のクエリの時間を測る。
// 時間は環境で変わるので、ふだんは流さない（VULNORA_PERF_DIFF=1 のときだけ）。流し方:
//
//	docker compose -f infra/compose.test.yaml run --rm -e VULNORA_PERF_DIFF=1 test \
//	  go test -count=1 -run TestDiffPerformance -v ./internal/store/
//	docker compose -f infra/compose.test.yaml down
//
// VULNORA_PERF_DIFF_EXPLAIN=1 を足すと、「消えた」の件数のクエリの実行計画も出す。
// 前回と今回に perfFindings 件ずつ置き、半分を入れ替える。同じ識別子の検出も混ぜる（1つにまとめる経路を通すため）。
const perfFindings = 5000

// perfLimit は、1つのクエリにかかってよい時間の目安（#253 の完了条件は 1 秒程度）。超えたらテストを失敗にする。
const perfLimit = time.Second

func TestDiffPerformance(t *testing.T) {
	if os.Getenv("VULNORA_PERF_DIFF") != "1" {
		t.Skip("VULNORA_PERF_DIFF=1 のときだけ流す")
	}
	ctx := context.Background()
	s := openTest(t)
	pr, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	tasks := []NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}, {Tool: "trivy", Category: "sca", Image: "i"}}

	// i 番目の検出。10 件に 1 件は、ひとつ前と同じ識別子にする。
	mk := func(i int) Finding {
		n := i
		if i%10 == 9 {
			n = i - 1
		}
		tool, dir := "semgrep", "src"
		if i%2 == 1 {
			tool, dir = "trivy", "docs"
		}
		fp := fmt.Sprintf("fp-%06d", n)
		return Finding{ProjectID: pr.ID, Tool: tool, Category: "sast", RuleID: fp, Title: "x", Severity: "low", Priority: 3,
			FilePath: fmt.Sprintf("u1/%s/f%d.go", dir, n), Fingerprint: fp}
	}
	run := func(sc RunScope, from int) int64 {
		t.Helper()
		id, err := s.CreateScanRunFor(ctx, pr.ID, "u1", sc, tasks)
		if err != nil {
			t.Fatal(err)
		}
		fs := make([]Finding, 0, perfFindings)
		for i := from; i < from+perfFindings; i++ {
			f := mk(i)
			f.ScanRunID = id
			fs = append(fs, f)
		}
		if err := s.InsertFindings(ctx, fs); err != nil {
			t.Fatal(err)
		}
		ts, _ := s.ListScanTasks(ctx, id)
		for _, tk := range ts {
			if err := s.FinishScanTask(ctx, tk.ID, StatusSucceeded, nil, 0, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.FinishScanRun(ctx, id, StatusSucceeded, ""); err != nil {
			t.Fatal(err)
		}
		return id
	}
	narrow := func() RunScope {
		sc, msg := scanscope.Normalize(scanscope.Scope{Include: []string{"src/"}, Exclude: []string{"**/f1*.go"}, Tools: []string{"sast", "secrets"}})
		if msg != "" {
			t.Fatal(msg)
		}
		inc, exc := sc.Regexps()
		return RunScope{Raw: scanscope.Encode(sc), IncludeRe: inc, ExcludeRe: exc}
	}

	prev := run(RunScope{}, 0)
	cur := run(RunScope{}, perfFindings/2)
	scoped := run(narrow(), perfFindings/2)

	measure := func(name string, f func() error) {
		t.Helper()
		start := time.Now()
		if err := f(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d := time.Since(start)
		t.Logf("%-40s %8.3fs", name, d.Seconds())
		if d > perfLimit {
			t.Errorf("%s: %v かかった（目安 %v）", name, d, perfLimit)
		}
	}
	// 件数も確かめる（速くするための書き換えで、比較の基準が変わっていないこと）。
	// 前回は 0〜4999 番、今回は 2500〜7499 番。10 件に 1 件は前の番と同じ識別子なので、識別子は前回・今回とも 4,500 種類。
	// 消えた: 前回だけにある識別子（0〜2499 番の 2,250 種類）。新規: 今回だけにある検出の行（5000〜7499 番の 2,500 行）。
	// 条件ありの回では、前回だけにある識別子が、消えたと対象外に分かれる（重ならず、足すと 2,250）。
	// 新規は前回の条件の中だけで判定し、前回には条件がないので、条件ありの回でも 2,500 行のまま。
	const wantGone, wantNew = 2250, 2500
	for _, c := range []struct {
		name      string
		run, prev int64
		scoped    bool
	}{{"条件なし", cur, prev, false}, {"条件あり", scoped, prev, true}} {
		var missing, outOfScope, added int
		measure(c.name+": 消えた（件数と先頭 100 件）", func() (err error) {
			_, missing, err = s.MissingFindings(ctx, c.run, c.prev, 0, 100)
			return err
		})
		measure(c.name+": 対象外の件数", func() (err error) {
			outOfScope, err = s.OutOfScopeCount(ctx, c.run, c.prev)
			return err
		})
		measure(c.name+": 新規の件数", func() (err error) {
			added, err = s.CountNewFindings(ctx, c.run, c.prev)
			return err
		})
		switch {
		case missing+outOfScope != wantGone:
			t.Errorf("%s: 消えた %d + 対象外 %d, want 計 %d", c.name, missing, outOfScope, wantGone)
		case added != wantNew:
			t.Errorf("%s: 新規 %d, want %d", c.name, added, wantNew)
		case c.scoped == (outOfScope == 0):
			t.Errorf("%s: 対象外 %d（条件ありの回だけ 1 件以上になる）", c.name, outOfScope)
		}
		measure(c.name+": 一覧（新規の印つき、先頭 100 件）", func() error {
			_, _, err := s.ListFindings(ctx, c.run, FindingFilter{PrevRunID: c.prev, Limit: 100})
			return err
		})
		measure(c.name+": 一覧（新規だけ）", func() error {
			_, _, err := s.ListFindings(ctx, c.run, FindingFilter{PrevRunID: c.prev, OnlyNew: true, Limit: 100})
			return err
		})
	}

	if os.Getenv("VULNORA_PERF_DIFF_EXPLAIN") == "1" {
		explain := func(name, query string, args ...any) {
			t.Helper()
			rows, err := s.db.QueryContext(ctx, `EXPLAIN (ANALYZE, BUFFERS) `+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var plan []string
			for rows.Next() {
				var l string
				if err := rows.Scan(&l); err != nil {
					t.Fatal(err)
				}
				plan = append(plan, l)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			t.Log("実行計画（" + name + "）:\n" + strings.Join(plan, "\n"))
		}
		args := missingArgs(cur, prev)
		explain("消えた・件数", `SELECT COUNT(*) FROM `+findingFrom+` WHERE `+missingCond, args...)
		explain("消えた・一覧", `SELECT `+findingColumns+` FROM `+findingFrom+` WHERE `+missingCond+`
			ORDER BY `+effectivePriority+`, f.category, f.file_path, f.start_line, f.id LIMIT ? OFFSET ?`, append(args, 100, 0)...)
	}
}

// Issue #253: 差分のクエリが使う索引（マイグレーション 0021）があること。ふだんのテストでも確かめる。
func TestFindingsRunFingerprintIndex(t *testing.T) {
	s := openTest(t)
	var def string
	err := s.db.QueryRowContext(context.Background(),
		`SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_findings_run_fp'`).Scan(&def)
	if err != nil || !strings.Contains(def, "(scan_run_id, fingerprint, id)") {
		t.Fatalf("索引 = %q, err = %v", def, err)
	}
}
