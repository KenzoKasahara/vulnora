package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// 取得元。外部通信の許可リストに入れた接続先で、コードで固定する（Issue #52、2026-11-12 に利用者と合意）。どちらも認証は要らない。
const (
	// EPSSURL は FIRST の EPSS の全件（gzip の CSV）。同じホストの日付つきファイルへリダイレクトする。
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	// KEVURL は CISA の KEV のカタログ（JSON）。
	KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	// ダウンロードするファイルの上限。2026-11 時点で EPSS は約 3MB、KEV は約 2MB。
	maxDownloadBytes = 64 << 20
	fetchTimeout     = 5 * time.Minute
	maxRedirects     = 3
	userAgent        = "vulnora"
	filePerm         = 0o600
	dirPerm          = 0o700
)

// Fetcher は EPSS と KEV を取得する。
type Fetcher struct {
	Client  *http.Client
	EPSSURL string
	KEVURL  string
}

// NewFetcher は固定の取得元を使う Fetcher を返す。
func NewFetcher() *Fetcher {
	return &Fetcher{
		Client:  &http.Client{Timeout: fetchTimeout, CheckRedirect: CheckRedirect},
		EPSSURL: EPSSURL,
		KEVURL:  KEVURL,
	}
}

// CheckRedirect は、リダイレクトを最初の要求と同じホストの HTTPS に限る。ほかの接続先へは進まない。
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.New("リダイレクトが多すぎます")
	}
	if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
		return errors.New("別の接続先へのリダイレクトには進みません")
	}
	return nil
}

// Fetch は EPSS と KEV を取得して dir に置く。進み具合を w に書く。
// 中身を検証してから置き換えるので、取得に失敗しても前のデータは残る。
func (f *Fetcher) Fetch(ctx context.Context, dir string, w io.Writer) error {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	fmt.Fprintf(w, "> EPSS を取得 %s\n", f.EPSSURL)
	err := f.download(ctx, f.EPSSURL, filepath.Join(dir, epssFile), func(path string) error {
		date, err := readEPSSDate(path)
		if err != nil {
			return err
		}
		rows, err := readEPSS(path, nil)
		if err != nil {
			return err
		}
		if rows == 0 {
			return errors.New("データがありません")
		}
		fmt.Fprintf(w, "  %s 時点、%d 件\n", date, rows)
		return nil
	})
	if err != nil {
		return fmt.Errorf("EPSS を取得できません: %w", err)
	}
	fmt.Fprintf(w, "> KEV を取得 %s\n", f.KEVURL)
	err = f.download(ctx, f.KEVURL, filepath.Join(dir, kevFile), func(path string) error {
		k, err := readKEV(path)
		if err != nil {
			return err
		}
		if k.CatalogVersion == "" || len(k.Vulnerabilities) == 0 {
			return errors.New("データがありません")
		}
		fmt.Fprintf(w, "  版 %s、%d 件\n", k.CatalogVersion, len(k.Vulnerabilities))
		return nil
	})
	if err != nil {
		return fmt.Errorf("KEV を取得できません: %w", err)
	}
	return nil
}

// download は url を dest と同じディレクトリの一時ファイルに保存し、validate が通ったら dest に置き換える。
func (f *Fetcher) download(ctx context.Context, url, dest string, validate func(path string) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	res, err := f.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	// 一時ファイルも同じディレクトリに作る（OS の共有一時ディレクトリは使わない。名前の変更で置き換えるため）。
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	n, err := io.Copy(tmp, io.LimitReader(res.Body, maxDownloadBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxDownloadBytes {
		return fmt.Errorf("ファイルが大きすぎます（上限 %d MB）", maxDownloadBytes>>20)
	}
	if err := validate(tmpPath); err != nil {
		return fmt.Errorf("内容が不正です: %w", err)
	}
	if err := os.Chmod(tmpPath, filePerm); err != nil {
		return err
	}
	return os.Rename(tmpPath, dest)
}
