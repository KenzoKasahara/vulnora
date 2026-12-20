// Package intel は、CVE が実際に悪用されているか（KEV）、悪用されやすいか（EPSS）のデータを扱う（Issue #52）。
//
//   - KEV: CISA の Known Exploited Vulnerabilities。悪用が確認された CVE の一覧
//   - EPSS: FIRST の Exploit Prediction Scoring System。30日以内に悪用される確率（0〜1）
//
// データは update-db のときにだけ取得してデータ保存先に置き、スキャンのときはそのファイルを読むだけで通信しない。
// 取得で送るのはダウンロードの要求だけで、検出結果や CVE 番号は送らない。
package intel

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	epssFile = "epss.csv.gz"
	kevFile  = "kev.json"

	// DefaultEPSSThreshold は優先度を1段階上げる EPSS の閾値の既定値。
	DefaultEPSSThreshold = 0.1

	// maxEPSSRawBytes は展開後の EPSS の上限。2026-11 時点で約 12MB。壊れた、または細工された圧縮ファイルで読み続けないため。
	maxEPSSRawBytes = 512 << 20
	epssHeader      = "cve,epss,percentile"
)

// 優先度を上げた理由（findings.priority_boost）。
const (
	BoostNone = ""
	BoostKEV  = "kev"
	BoostEPSS = "epss"
)

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// NormalizeCVE は CVE 番号を大文字にそろえて返す。CVE 番号の形でなければ空。
func NormalizeCVE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !cvePattern.MatchString(s) {
		return ""
	}
	return s
}

// Entry は CVE 1件のデータ。
type Entry struct {
	// EPSS は 0〜1。HasEPSS が false なら、EPSS のデータに無い。
	EPSS    float64
	HasEPSS bool
	// KEV は CISA の KEV に載っていれば true。
	KEV bool
}

// Status は取得済みのデータの状態。取得していない項目は空。
type Status struct {
	// EPSSDate は EPSS の算出日（YYYY-MM-DD）。
	EPSSDate      string     `json:"epssDate"`
	EPSSFetchedAt *time.Time `json:"epssFetchedAt"`
	// KEVVersion は KEV のカタログの版（例: 2026.11.10）。
	KEVVersion   string     `json:"kevVersion"`
	KEVFetchedAt *time.Time `json:"kevFetchedAt"`
}

// Boost は EPSS・KEV を考慮した優先度と、上げた理由を返す。優先度は 0（P0）が最優先。
//
//   - KEV に載っていれば、重大度にかかわらず P0
//   - EPSS が threshold 以上なら、1段階上げる（P0 が上限）
//
// 優先度が変わらないとき（もともと P0 のときなど）は、理由は空。
func Boost(base int, e Entry, threshold float64) (priority int, reason string) {
	if base <= 0 {
		return base, BoostNone
	}
	if e.KEV {
		return 0, BoostKEV
	}
	if e.HasEPSS && e.EPSS >= threshold {
		return base - 1, BoostEPSS
	}
	return base, BoostNone
}

// ValidThreshold は EPSS の閾値として使える値かを返す。0 は全件が対象になるので認めない。
func ValidThreshold(v float64) bool { return v > 0 && v <= 1 }

// Lookup は dir にあるデータから、cves（NormalizeCVE 済み）に当たるものを返す。
// データを取得していなければ、空の結果を返す（エラーにしない）。
func Lookup(dir string, cves []string) (map[string]Entry, error) {
	out := map[string]Entry{}
	if len(cves) == 0 {
		return out, nil
	}
	want := make(map[string]bool, len(cves))
	for _, c := range cves {
		want[c] = true
	}
	_, err := readEPSS(filepath.Join(dir, epssFile), func(cve string, score float64) {
		if want[cve] {
			e := out[cve]
			e.EPSS, e.HasEPSS = score, true
			out[cve] = e
		}
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("EPSS: %w", err)
	}
	k, err := readKEV(filepath.Join(dir, kevFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("KEV: %w", err)
	}
	for _, v := range k.Vulnerabilities {
		if c := NormalizeCVE(v.CVEID); want[c] {
			e := out[c]
			e.KEV = true
			out[c] = e
		}
	}
	return out, nil
}

// GetStatus は dir にあるデータの状態を返す。読めないファイルは未取得として扱う。
//
// KEV の JSON（約 2MB）を呼ぶたびに読み直さないよう、最後に読んだ結果を、2つのファイルの更新日時と大きさを鍵にして持つ（Issue #374）。
// update-db は別のプロセスで動き、ファイルを名前の変更で置き換えるので、鍵が変われば読み直す。
func GetStatus(dir string) Status {
	key := statusKey{dir: dir, epss: stampOf(filepath.Join(dir, epssFile)), kev: stampOf(filepath.Join(dir, kevFile))}
	statusCache.mu.Lock()
	defer statusCache.mu.Unlock()
	if statusCache.ok && statusCache.key == key {
		return statusCache.st.clone()
	}
	var st Status
	// ファイルがあるのに読めなかったとき（ほかのプログラムが一時的に開いている、壊れているなど）は、結果を持たない。
	// 次の呼び出しで読み直す（持つと、ファイルが変わるまで「未取得」を返し続けるため）。
	complete := true
	if date, err := readEPSSDate(filepath.Join(dir, epssFile)); err == nil {
		st.EPSSDate, st.EPSSFetchedAt = date, modTime(filepath.Join(dir, epssFile))
	} else if key.epss.exists {
		complete = false
	}
	if k, err := readKEV(filepath.Join(dir, kevFile)); err == nil && k.CatalogVersion != "" {
		st.KEVVersion, st.KEVFetchedAt = k.CatalogVersion, modTime(filepath.Join(dir, kevFile))
	} else if key.kev.exists {
		complete = false
	}
	if complete {
		statusCache.key, statusCache.st, statusCache.ok = key, st, true
	}
	return st.clone()
}

// fileStamp は、ファイルが変わったかを見分けるための更新日時と大きさ。無いファイルは exists が false。
type fileStamp struct {
	exists bool
	size   int64
	mod    time.Time
}

type statusKey struct {
	dir       string
	epss, kev fileStamp
}

var statusCache struct {
	mu  sync.Mutex
	ok  bool
	key statusKey
	st  Status
}

func stampOf(path string) fileStamp {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{exists: true, size: fi.Size(), mod: fi.ModTime()}
}

// clone は、時刻のポインタを写した Status を返す（呼び出し側が書き換えても、持っている結果に響かないように）。
func (s Status) clone() Status {
	if s.EPSSFetchedAt != nil {
		t := *s.EPSSFetchedAt
		s.EPSSFetchedAt = &t
	}
	if s.KEVFetchedAt != nil {
		t := *s.KEVFetchedAt
		s.KEVFetchedAt = &t
	}
	return s
}

func modTime(path string) *time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	t := fi.ModTime().UTC()
	return &t
}

// openEPSS は EPSS のファイルを開き、先頭のコメント行から算出日を読む。返す Scanner は見出し行の次から始まる。
func openEPSS(path string) (sc *bufio.Scanner, date string, closeFn func(), err error) {
	f, err := os.Open(path) //nolint:gosec // G304: データ保存先の配下の、固定の名前のファイル
	if err != nil {
		return nil, "", nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, "", nil, err
	}
	closeFn = func() { _ = zr.Close(); _ = f.Close() }
	sc = bufio.NewScanner(io.LimitReader(zr, maxEPSSRawBytes))
	// 先頭は「#model_version:v2026.06.15,score_date:2026-11-11T12:00:22Z」のようなコメント行で、次が見出し行。
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			if _, v, ok := strings.Cut(line, "score_date:"); ok && len(v) >= 10 {
				if _, perr := time.Parse(time.DateOnly, v[:10]); perr == nil {
					date = v[:10]
				}
			}
			continue
		}
		if line != epssHeader {
			closeFn()
			return nil, "", nil, errors.New("見出し行が想定と違います")
		}
		return sc, date, closeFn, nil
	}
	closeFn()
	if err := sc.Err(); err != nil {
		return nil, "", nil, err
	}
	return nil, "", nil, errors.New("データがありません")
}

func readEPSSDate(path string) (string, error) {
	_, date, closeFn, err := openEPSS(path)
	if err != nil {
		return "", err
	}
	closeFn()
	if date == "" {
		return "", errors.New("算出日がありません")
	}
	return date, nil
}

// readEPSS は EPSS の全行を読み、1行ごとに fn を呼ぶ。行数を返す。形の崩れた行があればエラーにする。
func readEPSS(path string, fn func(cve string, score float64)) (rows int, err error) {
	sc, _, closeFn, err := openEPSS(path)
	if err != nil {
		return 0, err
	}
	defer closeFn()
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		cve, rest, ok := strings.Cut(line, ",")
		if !ok {
			return rows, fmt.Errorf("%d 行目の形が不正です", rows+1)
		}
		scoreText, _, _ := strings.Cut(rest, ",")
		score, perr := strconv.ParseFloat(scoreText, 64)
		if perr != nil || score < 0 || score > 1 || NormalizeCVE(cve) == "" {
			return rows, fmt.Errorf("%d 行目の形が不正です", rows+1)
		}
		rows++
		if fn != nil {
			fn(strings.ToUpper(cve), score)
		}
	}
	return rows, sc.Err()
}

// kevCatalog は KEV の JSON のうち、使う項目だけ。
type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

func readKEV(path string) (kevCatalog, error) {
	var k kevCatalog
	f, err := os.Open(path) //nolint:gosec // G304: データ保存先の配下の、固定の名前のファイル
	if err != nil {
		return k, err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(&k); err != nil {
		return kevCatalog{}, err
	}
	return k, nil
}
