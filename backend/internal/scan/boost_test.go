package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// writeIntel は EPSS と KEV のデータを、update-db が置くのと同じ名前で置く。
func writeIntel(t *testing.T, dir, epss, kev string) {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(epss))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epss.csv.gz"), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kev.json"), []byte(kev), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	boostEPSS = "#model_version:v1,score_date:2026-11-11T12:00:22Z\ncve,epss,percentile\n" +
		"CVE-2099-0001,0.02,0.5\nCVE-2099-0002,0.35,0.97\nCVE-2099-0003,0.05,0.8\nCVE-2099-0004,0.9,0.99\n"
	boostKEV = `{"catalogVersion":"2026.11.10","vulnerabilities":[{"cveID":"CVE-2099-0003"}]}`
	// 重大度は順に MEDIUM（加点なし）、MEDIUM（EPSS）、LOW（KEV）、CRITICAL（もともと P0）、HIGH（データに無い CVE）、HIGH（CVE でない ID）。
	boostTrivy = `{"Results":[{"Target":"u1/package-lock.json","Vulnerabilities":[
		{"VulnerabilityID":"CVE-2099-0001","PkgName":"a","InstalledVersion":"1","Severity":"MEDIUM","Title":"t"},
		{"VulnerabilityID":"CVE-2099-0002","PkgName":"b","InstalledVersion":"1","Severity":"MEDIUM","Title":"t"},
		{"VulnerabilityID":"CVE-2099-0003","PkgName":"c","InstalledVersion":"1","Severity":"LOW","Title":"t"},
		{"VulnerabilityID":"CVE-2099-0004","PkgName":"d","InstalledVersion":"1","Severity":"CRITICAL","Title":"t"},
		{"VulnerabilityID":"CVE-2099-0005","PkgName":"e","InstalledVersion":"1","Severity":"HIGH","Title":"t"},
		{"VulnerabilityID":"GHSA-xxxx-yyyy-zzzz","PkgName":"f","InstalledVersion":"1","Severity":"HIGH","Title":"t"}]}]}`
)

type boostWant struct {
	priority int
	boost    string
	kev      bool
	epss     float64 // 負なら、EPSS のデータに無い
}

func runBoostScan(t *testing.T, prepare func(sc *Scanner, ws string)) (store.ScanRun, map[string]store.Finding) {
	t.Helper()
	ctx := context.Background()
	r := &fakeRunner{outputs: map[string]string{"semgrep": `{"results":[]}`, "trivy": boostTrivy, "gitleaks": `[]`, "checkov": `{"passed":0,"failed":0}`}}
	sc, st, ws := newScanner(t, r)
	_ = os.WriteFile(filepath.Join(ws.TrivyCacheDir(), "db"), []byte("x"), 0o600)
	if prepare != nil {
		prepare(sc, ws.IntelDir())
	}
	id, err := sc.Enqueue(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sc.execute(ctx, id)
	run, err := st.GetScanRun(ctx, id)
	if err != nil || run.Status != store.StatusSucceeded {
		t.Fatalf("run = %+v, err = %v", run, err)
	}
	fs, _, err := st.ListFindings(ctx, id, store.FindingFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	byPkg := map[string]store.Finding{}
	for _, f := range fs {
		byPkg[f.PackageName] = f
	}
	return run, byPkg
}

func checkBoost(t *testing.T, got map[string]store.Finding, want map[string]boostWant) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("検出 %d 件, want %d", len(got), len(want))
	}
	for pkg, w := range want {
		f := got[pkg]
		if f.Priority != w.priority || f.EffectivePriority != w.priority || f.PriorityBoost != w.boost || f.KEV != w.kev {
			t.Errorf("%s (%s): P%d boost=%q kev=%v, want P%d boost=%q kev=%v", pkg, f.CVEID, f.Priority, f.PriorityBoost, f.KEV, w.priority, w.boost, w.kev)
		}
		switch {
		case w.epss < 0 && f.EPSS != nil:
			t.Errorf("%s: epss = %v, want なし", pkg, *f.EPSS)
		case w.epss >= 0 && (f.EPSS == nil || *f.EPSS != w.epss):
			t.Errorf("%s: epss = %v, want %v", pkg, f.EPSS, w.epss)
		}
	}
}

// スキャンのときに、取得済みの EPSS・KEV で優先度を上げ、使ったデータと閾値をスキャンに残す。
func TestScanBoostsPriority(t *testing.T) {
	run, got := runBoostScan(t, func(_ *Scanner, dir string) { writeIntel(t, dir, boostEPSS, boostKEV) })
	checkBoost(t, got, map[string]boostWant{
		"a": {2, intel.BoostNone, false, 0.02},
		"b": {1, intel.BoostEPSS, false, 0.35}, // Medium（P2）→ EPSS で1段階
		"c": {0, intel.BoostKEV, true, 0.05},   // Low（P3）→ KEV で P0
		"d": {0, intel.BoostNone, false, 0.9},  // もともと P0
		"e": {1, intel.BoostNone, false, -1},   // データに無い CVE
		"f": {1, intel.BoostNone, false, -1},   // CVE 番号でない
	})
	if run.EPSSDate != "2026-11-11" || run.KEVVersion != "2026.11.10" || run.EPSSThreshold == nil || *run.EPSSThreshold != intel.DefaultEPSSThreshold {
		t.Fatalf("スキャンに残したデータ = %q %q %v", run.EPSSDate, run.KEVVersion, run.EPSSThreshold)
	}
	// 件数は上げた後の優先度で数える。
	if run.Counts != (store.Counts{P0: 2, P1: 3, P2: 1, Total: 6}) {
		t.Fatalf("counts = %+v", run.Counts)
	}
}

// データを取得していなくても、スキャンは成功し、加点なしになる。
func TestScanWithoutIntel(t *testing.T) {
	run, got := runBoostScan(t, nil)
	checkBoost(t, got, map[string]boostWant{
		"a": {2, intel.BoostNone, false, -1},
		"b": {2, intel.BoostNone, false, -1},
		"c": {3, intel.BoostNone, false, -1},
		"d": {0, intel.BoostNone, false, -1},
		"e": {1, intel.BoostNone, false, -1},
		"f": {1, intel.BoostNone, false, -1},
	})
	if run.EPSSDate != "" || run.KEVVersion != "" {
		t.Fatalf("スキャンに残したデータ = %q %q", run.EPSSDate, run.KEVVersion)
	}
}

// データが壊れていても、スキャンは成功し、加点なしになる。
func TestScanWithBrokenIntel(t *testing.T) {
	_, got := runBoostScan(t, func(_ *Scanner, dir string) {
		writeIntel(t, dir, "#score_date:2026-11-11T00:00:00Z\ncve,epss,percentile\nCVE-2099-0002,broken,0.9\n", boostKEV)
	})
	if f := got["c"]; f.Priority != 3 || f.KEV || f.PriorityBoost != "" {
		t.Fatalf("壊れたデータで加点した: %+v", f)
	}
}

// 閾値は設定で変えられ、次のスキャンから使う。
func TestScanUsesThresholdSetting(t *testing.T) {
	run, got := runBoostScan(t, func(sc *Scanner, dir string) {
		writeIntel(t, dir, boostEPSS, boostKEV)
		if err := sc.SetEPSSThreshold(context.Background(), 0.5); err != nil {
			t.Fatal(err)
		}
	})
	if f := got["b"]; f.Priority != 2 || f.PriorityBoost != "" {
		t.Fatalf("閾値 0.5 で EPSS 0.35 を上げた: %+v", f)
	}
	if f := got["c"]; f.Priority != 0 || f.PriorityBoost != intel.BoostKEV {
		t.Fatalf("KEV は閾値に関係なく P0: %+v", f)
	}
	if run.EPSSThreshold == nil || *run.EPSSThreshold != 0.5 {
		t.Fatalf("threshold = %v", run.EPSSThreshold)
	}
}

func TestEPSSThresholdSetting(t *testing.T) {
	ctx := context.Background()
	sc, st, _ := newScanner(t, &fakeRunner{})
	if v, err := sc.EPSSThreshold(ctx); err != nil || v != intel.DefaultEPSSThreshold {
		t.Fatalf("既定値 = %v, err = %v", v, err)
	}
	if err := sc.SetEPSSThreshold(ctx, 0.25); err != nil {
		t.Fatal(err)
	}
	if v, _ := sc.EPSSThreshold(ctx); v != 0.25 {
		t.Fatalf("保存後 = %v", v)
	}
	// 保存された値が使えないときは既定値に戻す。
	for _, bad := range []string{"abc", "0", "-1", "2", "NaN"} {
		if err := st.SetSettings(ctx, map[string]string{settingEPSSThreshold: bad}); err != nil {
			t.Fatal(err)
		}
		if v, _ := sc.EPSSThreshold(ctx); v != intel.DefaultEPSSThreshold {
			t.Errorf("%q: %v", bad, v)
		}
	}
}
