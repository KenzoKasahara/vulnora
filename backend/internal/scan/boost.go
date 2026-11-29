package scan

import (
	"context"
	"log/slog"
	"slices"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// settingEPSSThreshold は、優先度を1段階上げる EPSS の閾値の設定キー（Issue #52）。
const settingEPSSThreshold = "priority.epss_threshold"

// EPSSThreshold は EPSS の閾値を返す。未設定、または保存された値が使えないときは既定値。
func (s *Scanner) EPSSThreshold(ctx context.Context) (float64, error) {
	v, ok, err := s.Store.GetSetting(ctx, settingEPSSThreshold)
	if err != nil {
		return 0, err
	}
	if ok {
		if f, err := strconv.ParseFloat(v, 64); err == nil && intel.ValidThreshold(f) {
			return f, nil
		}
	}
	return intel.DefaultEPSSThreshold, nil
}

// SetEPSSThreshold は EPSS の閾値を保存する。先に intel.ValidThreshold で検証すること。次のスキャンから使う。
func (s *Scanner) SetEPSSThreshold(ctx context.Context, v float64) error {
	return s.Store.SetSettings(ctx, map[string]string{settingEPSSThreshold: strconv.FormatFloat(v, 'f', -1, 64)})
}

// IntelStatus は取得済みの EPSS・KEV のデータの状態を返す。
func (s *Scanner) IntelStatus() intel.Status { return intel.GetStatus(s.WS.IntelDir()) }

// booster は、スキャン1回の中で EPSS・KEV による加点に使う設定。
type booster struct {
	dir       string
	threshold float64
}

// newBooster は、スキャンで使う閾値とデータの版を決めて、スキャンに記録する。
// データを取得していなくてもスキャンは続ける（加点なしになる）。スキャン中は通信せず、データ保存先のファイルを読むだけ。
//
// 再実行（Issue #54）で SCA のツールが成功済みのときは、記録を変えない。CVE を持つ検出は SCA だけなので、
// その検出に使ったデータと閾値の記録を、あとの再実行で書き換えないため。
func (s *Scanner) newBooster(ctx context.Context, log *slog.Logger, run store.ScanRun) *booster {
	runID := run.ID
	if run.EPSSThreshold != nil && slices.ContainsFunc(run.Tasks, func(t store.ScanTask) bool {
		return t.Category == CategorySCA && t.Status == store.StatusSucceeded
	}) {
		return &booster{dir: s.WS.IntelDir(), threshold: *run.EPSSThreshold}
	}
	threshold, err := s.EPSSThreshold(ctx)
	if err != nil {
		log.Error("load epss threshold", "err", err)
		threshold = intel.DefaultEPSSThreshold
	}
	st := s.IntelStatus()
	if err := s.Store.SetScanRunIntel(ctx, runID, st.EPSSDate, st.KEVVersion, threshold); err != nil {
		log.Error("record intel", "err", err)
	}
	if st.EPSSDate == "" && st.KEVVersion == "" {
		log.Info("EPSS と KEV のデータがありません。加点なしでスキャンします")
	}
	return &booster{dir: s.WS.IntelDir(), threshold: threshold}
}

// apply は CVE 番号を持つ検出に EPSS と KEV を付け、優先度を上げる。上げた理由を PriorityBoost に残す。
func (b *booster) apply(findings []store.Finding) error {
	var cves []string
	for _, f := range findings {
		if c := intel.NormalizeCVE(f.CVEID); c != "" {
			cves = append(cves, c)
		}
	}
	entries, err := intel.Lookup(b.dir, cves)
	if err != nil {
		return err
	}
	for i := range findings {
		e, ok := entries[intel.NormalizeCVE(findings[i].CVEID)]
		if !ok {
			continue
		}
		if e.HasEPSS {
			findings[i].EPSS = &e.EPSS
		}
		findings[i].KEV = e.KEV
		findings[i].Priority, findings[i].PriorityBoost = intel.Boost(findings[i].Priority, e, b.threshold)
	}
	return nil
}
