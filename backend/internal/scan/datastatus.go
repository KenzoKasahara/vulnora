package scan

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// clockSkew は、取得日時が未来でも時計のずれとして許す幅。これを超えて未来の日時は、信用せず古い扱いにする。
const clockSkew = 24 * time.Hour

// imageCacheTTL は、イメージの有無の結果を使い回す時間。画面を開くたびに docker を起動しないため。
const imageCacheTTL = 30 * time.Second

// imageCache は、イメージの有無の結果。mu を持っている間に確かめるので、同時の要求は1回の実行にまとまる。
type imageCache struct {
	mu    sync.Mutex
	state string
	at    time.Time
}

// StaleAfter は、update-db で取得したデータを古いとみなすまでの時間（Issue #218。2026-11-24 に利用者が 7 日の固定値に決定）。
const StaleAfter = 7 * 24 * time.Hour

// データの状態（DataItem.State）。
const (
	DataMissing = "missing" // 取得していない
	DataStale   = "stale"   // 取得してから StaleAfter を超えた
	DataOK      = "ok"
)

// イメージの状態（DataStatus.Images）。
const (
	ImagesOK      = "ok"
	ImagesMissing = "missing" // 足りないイメージがある（update-db をしていない、アプリを更新して digest が変わった）
	ImagesUnknown = "unknown" // Docker に問い合わせられなかった（Docker が止まっているなど）
)

// imageCheckTimeout は、イメージの有無を Docker に問い合わせるときの上限。画面の表示を待たせないため短くする。
const imageCheckTimeout = 10 * time.Second

// maxTrivyMetadataBytes は Trivy の metadata.json の上限。数百バイトのファイルなので、大きなものは読まない。
const maxTrivyMetadataBytes = 64 << 10

// DataItem は update-db で取得するデータ1つの状態。
type DataItem struct {
	FetchedAt *time.Time `json:"fetchedAt"`
	State     string     `json:"state"`
}

// DataStatus は update-db で取得したデータの状態（Issue #218）。
// 表示のために外部と通信しない。データ保存先のファイルと、手元の Docker のイメージの一覧を見るだけ。
type DataStatus struct {
	StaleAfterDays int      `json:"staleAfterDays"`
	TrivyDB        DataItem `json:"trivyDb"`
	EPSS           DataItem `json:"epss"`
	KEV            DataItem `json:"kev"`
	Images         string   `json:"images"`
	// NeedsUpdate は、update-db を実行したほうがよいとき true。イメージの状態が unknown のときは、それだけでは true にしない。
	NeedsUpdate bool `json:"needsUpdate"`
}

// DataStatus は update-db で取得したデータの状態を返す。now は古さの判定の基準の時刻。
func (s *Scanner) DataStatus(ctx context.Context, now time.Time) DataStatus {
	in := s.IntelStatus()
	st := DataStatus{
		StaleAfterDays: int(StaleAfter / (24 * time.Hour)),
		TrivyDB:        dataItem(TrivyDBFetchedAt(s.WS.TrivyCacheDir()), now),
		EPSS:           dataItem(in.EPSSFetchedAt, now),
		KEV:            dataItem(in.KEVFetchedAt, now),
		Images:         s.imagesState(ctx),
	}
	for _, it := range []DataItem{st.TrivyDB, st.EPSS, st.KEV} {
		if it.State != DataOK {
			st.NeedsUpdate = true
		}
	}
	if st.Images == ImagesMissing {
		st.NeedsUpdate = true
	}
	return st
}

func dataItem(fetchedAt *time.Time, now time.Time) DataItem {
	switch {
	case fetchedAt == nil:
		return DataItem{State: DataMissing}
	case now.Sub(*fetchedAt) > StaleAfter, fetchedAt.After(now.Add(clockSkew)):
		return DataItem{FetchedAt: fetchedAt, State: DataStale}
	default:
		return DataItem{FetchedAt: fetchedAt, State: DataOK}
	}
}

// TrivyDBFetchedAt は、Trivy の脆弱性 DB を取得した日時を返す。DB が無ければ nil。
// Trivy がキャッシュに置く metadata.json の DownloadedAt を読む。Java DB もあれば、古いほうを返す（update-db で両方を取るため）。
func TrivyDBFetchedAt(cacheDir string) *time.Time {
	db := trivyDownloadedAt(filepath.Join(cacheDir, "db", "metadata.json"))
	if db == nil {
		return nil
	}
	if java := trivyDownloadedAt(filepath.Join(cacheDir, "java-db", "metadata.json")); java != nil && java.Before(*db) {
		return java
	}
	return db
}

// trivyDownloadedAt は、通常のファイルのときだけ読む。trivy-cache はスキャンのコンテナに書き込める形でマウントするため、
// シンボリックリンク（リンク先を開く）や FIFO（開いたまま返らない）に差し替えられていたら、取得していない扱いにする。
func trivyDownloadedAt(path string) *time.Time {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: データ保存先の配下の、固定の名前のファイル
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	var m struct {
		DownloadedAt time.Time `json:"DownloadedAt"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxTrivyMetadataBytes)).Decode(&m); err != nil || m.DownloadedAt.IsZero() {
		return nil
	}
	t := m.DownloadedAt.UTC()
	return &t
}

// imagesState は、update-db で取得するイメージ（スキャンツールと Marp CLI）が手元にそろっているかを返す。
// docker image inspect は手元の Docker に問い合わせるだけで、レジストリには通信しない。
// 結果は imageCacheTTL の間使い回し、同時の要求は1回の実行にまとめる（閲覧者が呼べる API から docker を起動するため）。
func (s *Scanner) imagesState(ctx context.Context) string {
	c := &s.imageCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != "" && time.Since(c.at) < imageCacheTTL {
		return c.state
	}
	c.state, c.at = s.inspectImages(ctx), time.Now()
	return c.state
}

func (s *Scanner) inspectImages(ctx context.Context) string {
	args := []string{"image", "inspect", "--format", "{{.Id}}"}
	for _, t := range Tools() {
		args = append(args, s.images[t.Name])
	}
	args = append(args, s.images[ImageMarp])
	cctx, cancel := context.WithTimeout(ctx, imageCheckTimeout)
	defer cancel()
	res, err := s.Runner.Run(cctx, s.DockerPath, args)
	switch {
	case err != nil:
		return ImagesUnknown
	case res.ExitCode == 0:
		return ImagesOK
	case strings.Contains(strings.ToLower(res.Stderr), "no such image"):
		return ImagesMissing
	default:
		return ImagesUnknown
	}
}
