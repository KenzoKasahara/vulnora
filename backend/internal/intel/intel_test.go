package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	sampleEPSS = "#model_version:v2026.06.15,score_date:2026-11-11T12:00:22Z\n" +
		"cve,epss,percentile\n" +
		"CVE-2021-44228,0.94358,0.99957\n" +
		"CVE-2099-0001,0.1,0.93\n" +
		"CVE-2099-0002,0.09999,0.92\n" +
		"CVE-2099-0003,0.00012,0.01\n"
	sampleKEV = `{"title":"CISA Catalog","catalogVersion":"2026.11.10","count":2,
		"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache"},{"cveID":"CVE-2099-0003"}]}`
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// writeData は dir に EPSS と KEV のファイルを置く。空文字列の項目は置かない。
func writeData(t *testing.T, dir, epss, kev string) {
	t.Helper()
	if epss != "" {
		if err := os.WriteFile(filepath.Join(dir, epssFile), gz(t, epss), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if kev != "" {
		if err := os.WriteFile(filepath.Join(dir, kevFile), []byte(kev), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBoost(t *testing.T) {
	kev := Entry{KEV: true}
	epss := func(v float64) Entry { return Entry{EPSS: v, HasEPSS: true} }
	tests := []struct {
		name       string
		base       int
		e          Entry
		threshold  float64
		want       int
		wantReason string
	}{
		{"データなし", 2, Entry{}, 0.1, 2, BoostNone},
		{"KEV は重大度にかかわらず P0", 3, kev, 0.1, 0, BoostKEV},
		{"KEV（P1 から）", 1, kev, 0.1, 0, BoostKEV},
		{"KEV でも、もともと P0 なら理由は付けない", 0, kev, 0.1, 0, BoostNone},
		{"EPSS が閾値ちょうどなら1段階上げる", 2, epss(0.1), 0.1, 1, BoostEPSS},
		{"EPSS が閾値より上", 3, epss(0.5), 0.1, 2, BoostEPSS},
		{"EPSS が閾値より下", 2, epss(0.0999), 0.1, 2, BoostNone},
		{"EPSS で上げるのは1段階だけ", 3, epss(0.99), 0.1, 2, BoostEPSS},
		{"EPSS で P1 は P0 になる", 1, epss(0.2), 0.1, 0, BoostEPSS},
		{"EPSS でも、もともと P0 なら変わらない", 0, epss(0.9), 0.1, 0, BoostNone},
		{"KEV と EPSS の両方なら KEV", 3, Entry{KEV: true, EPSS: 0.9, HasEPSS: true}, 0.1, 0, BoostKEV},
		{"閾値を変えられる", 2, epss(0.3), 0.5, 2, BoostNone},
		{"EPSS のデータに無い CVE は 0 として扱わない", 2, Entry{EPSS: 0.9}, 0.1, 2, BoostNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := Boost(tt.base, tt.e, tt.threshold)
			if got != tt.want || reason != tt.wantReason {
				t.Fatalf("Boost = P%d (%q), want P%d (%q)", got, reason, tt.want, tt.wantReason)
			}
		})
	}
}

func TestValidThreshold(t *testing.T) {
	for v, want := range map[float64]bool{0.1: true, 1: true, 0.001: true, 0: false, -0.1: false, 1.01: false} {
		if got := ValidThreshold(v); got != want {
			t.Errorf("ValidThreshold(%v) = %v, want %v", v, got, want)
		}
	}
}

func TestNormalizeCVE(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2021-44228":   "CVE-2021-44228",
		" cve-2021-44228 ": "CVE-2021-44228",
		"CVE-2099-123456":  "CVE-2099-123456",
		"GHSA-xxxx":        "",
		"CVE-2021-1":       "",
		"":                 "",
		"CVE-2021-44228,x": "",
	} {
		if got := NormalizeCVE(in); got != want {
			t.Errorf("NormalizeCVE(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLookup(t *testing.T) {
	dir := t.TempDir()
	cves := []string{"CVE-2021-44228", "CVE-2099-0002", "CVE-2099-0003", "CVE-2000-9999"}

	// データを取得していなければ、空の結果になる（エラーにしない）。
	got, err := Lookup(dir, cves)
	if err != nil || len(got) != 0 {
		t.Fatalf("データなし: %v, err = %v", got, err)
	}
	if st := GetStatus(dir); st != (Status{}) {
		t.Fatalf("データなしの状態 = %+v", st)
	}

	writeData(t, dir, sampleEPSS, sampleKEV)
	got, err = Lookup(dir, cves)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Entry{
		"CVE-2021-44228": {EPSS: 0.94358, HasEPSS: true, KEV: true},
		"CVE-2099-0002":  {EPSS: 0.09999, HasEPSS: true},
		"CVE-2099-0003":  {EPSS: 0.00012, HasEPSS: true, KEV: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got = %+v", got)
	}
	for c, w := range want {
		if got[c] != w {
			t.Errorf("%s = %+v, want %+v", c, got[c], w)
		}
	}
	// 対象の CVE が無ければファイルを読まない。
	if got, err := Lookup(filepath.Join(dir, "none"), nil); err != nil || len(got) != 0 {
		t.Fatalf("CVE なし: %v, %v", got, err)
	}

	st := GetStatus(dir)
	if st.EPSSDate != "2026-11-11" || st.KEVVersion != "2026.11.10" || st.EPSSFetchedAt == nil || st.KEVFetchedAt == nil {
		t.Fatalf("status = %+v", st)
	}

	// 片方だけでも使える。
	kevOnly := t.TempDir()
	writeData(t, kevOnly, "", sampleKEV)
	got, err = Lookup(kevOnly, cves)
	if err != nil || len(got) != 2 || !got["CVE-2099-0003"].KEV || got["CVE-2099-0003"].HasEPSS {
		t.Fatalf("KEV だけ: %+v, err = %v", got, err)
	}
	if st := GetStatus(kevOnly); st.EPSSDate != "" || st.KEVVersion == "" {
		t.Fatalf("KEV だけの状態 = %+v", st)
	}
}

func TestLookupBrokenData(t *testing.T) {
	cves := []string{"CVE-2021-44228"}
	for name, epss := range map[string]string{
		"見出し行が違う": "#score_date:2026-11-11T00:00:00Z\ncve,score\nCVE-2021-44228,0.9\n",
		"値が数値でない": "#score_date:2026-11-11T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,high,0.9\n",
		"値が範囲外":   "#score_date:2026-11-11T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,1.5,0.9\n",
		"CVE でない": "#score_date:2026-11-11T00:00:00Z\ncve,epss,percentile\n=cmd|x,0.5,0.9\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeData(t, dir, epss, sampleKEV)
			if _, err := Lookup(dir, cves); err == nil {
				t.Fatal("壊れた EPSS を読めてしまった")
			}
		})
	}
	t.Run("gzip でない", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, epssFile), []byte(sampleEPSS), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Lookup(dir, cves); err == nil {
			t.Fatal("gzip でない EPSS を読めてしまった")
		}
		if st := GetStatus(dir); st.EPSSDate != "" {
			t.Fatalf("status = %+v", st)
		}
	})
	t.Run("KEV が JSON でない", func(t *testing.T) {
		dir := t.TempDir()
		writeData(t, dir, sampleEPSS, "<html>")
		if _, err := Lookup(dir, cves); err == nil {
			t.Fatal("壊れた KEV を読めてしまった")
		}
	})
}

// newFeed は EPSS と KEV を配るテスト用の HTTPS サーバーと、それを使う Fetcher を返す。
func newFeed(t *testing.T, h http.Handler) (*httptest.Server, *Fetcher) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	c := srv.Client()
	c.CheckRedirect = CheckRedirect
	return srv, &Fetcher{Client: c, EPSSURL: srv.URL + "/epss-current.csv.gz", KEVURL: srv.URL + "/kev.json"}
}

func TestFetch(t *testing.T) {
	var agents []string
	mux := http.NewServeMux()
	// EPSS は本物と同じく、同じホストの日付つきファイルへ相対パスでリダイレクトする。
	mux.HandleFunc("/epss-current.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		w.Header().Set("Location", "epss-2026-11-11.csv.gz")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/epss-2026-11-11.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.ContentLength > 0 {
			t.Errorf("ダウンロードの要求に余計なものが付いている: %s", r.URL)
		}
		_, _ = w.Write(gz(t, sampleEPSS))
	})
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		_, _ = io.WriteString(w, sampleKEV)
	})
	_, f := newFeed(t, mux)

	dir := filepath.Join(t.TempDir(), "intel")
	var out bytes.Buffer
	if err := f.Fetch(context.Background(), dir, &out); err != nil {
		t.Fatalf("Fetch: %v\n%s", err, out.String())
	}
	if st := GetStatus(dir); st.EPSSDate != "2026-11-11" || st.KEVVersion != "2026.11.10" {
		t.Fatalf("status = %+v", st)
	}
	if !strings.Contains(out.String(), "2026-11-11 時点、4 件") || !strings.Contains(out.String(), "版 2026.11.10、2 件") {
		t.Fatalf("出力 = %s", out.String())
	}
	for _, a := range agents {
		if a != userAgent {
			t.Errorf("User-Agent = %q", a)
		}
	}
	// 一時ファイルを残さない。
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("残ったファイル = %v", entries)
	}
}

// 取得に失敗したとき、前に取得したデータを壊さない。
func TestFetchKeepsOldDataOnFailure(t *testing.T) {
	tests := []struct {
		name string
		epss func(w http.ResponseWriter, r *http.Request)
		want string
	}{
		{"HTTP エラー", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusServiceUnavailable) }, "HTTP 503"},
		{"gzip でない", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>error</html>") }, "内容が不正"},
		{"行が無い", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(gz(t, "#score_date:2026-11-12T00:00:00Z\ncve,epss,percentile\n"))
		}, "内容が不正"},
		{"大きすぎる", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.CopyN(w, zeroReader{}, maxDownloadBytes+2)
		}, "大きすぎます"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/epss-current.csv.gz", tt.epss)
			mux.HandleFunc("/kev.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, sampleKEV) })
			_, f := newFeed(t, mux)
			dir := t.TempDir()
			writeData(t, dir, sampleEPSS, sampleKEV)

			err := f.Fetch(context.Background(), dir, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			got, lerr := Lookup(dir, []string{"CVE-2021-44228"})
			if lerr != nil || !got["CVE-2021-44228"].KEV || got["CVE-2021-44228"].EPSS != 0.94358 {
				t.Fatalf("前のデータが残っていない: %+v, err = %v", got, lerr)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 2 {
				t.Fatalf("一時ファイルが残っている: %v", entries)
			}
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// リダイレクトは同じホストの HTTPS にだけ進む。
func TestFetchRejectsRedirectToOtherHost(t *testing.T) {
	var reached bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		_, _ = w.Write(gz(t, sampleEPSS))
	}))
	defer other.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		_, _ = w.Write(gz(t, sampleEPSS))
	}))
	defer plain.Close()

	for name, target := range map[string]string{"別のホスト": other.URL + "/x.csv.gz", "HTTP への格下げ": plain.URL + "/x.csv.gz"} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/epss-current.csv.gz", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusFound)
			})
			_, f := newFeed(t, mux)
			dir := t.TempDir()
			err := f.Fetch(context.Background(), dir, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "別の接続先") {
				t.Fatalf("err = %v", err)
			}
			if reached {
				t.Fatal("別の接続先に要求を送った")
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Fatalf("ファイルが残っている: %v", entries)
			}
		})
	}
}

// 取得元は固定で、認証情報や利用者のデータを含まない。
func TestFixedSources(t *testing.T) {
	f := NewFetcher()
	if f.EPSSURL != EPSSURL || f.KEVURL != KEVURL || f.Client.Timeout == 0 || f.Client.CheckRedirect == nil {
		t.Fatalf("fetcher = %+v", f)
	}
	for _, u := range []string{EPSSURL, KEVURL} {
		if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, "?@") {
			t.Errorf("取得元が想定と違う: %s", u)
		}
	}
}

// Issue #374: ファイルが変わらなければ読み直さず、更新日時か大きさが変われば読み直す。
func TestGetStatusCache(t *testing.T) {
	dir := t.TempDir()
	writeData(t, dir, sampleEPSS, sampleKEV)
	kevPath := filepath.Join(dir, kevFile)
	fi, err := os.Stat(kevPath)
	if err != nil {
		t.Fatal(err)
	}
	if st := GetStatus(dir); st.KEVVersion != "2026.11.10" {
		t.Fatalf("status = %+v", st)
	}

	// 大きさと更新日時を変えずに中身だけを書き換えると、読み直さないので前の版のまま。
	same := strings.Replace(sampleKEV, "2026.11.10", "2026.11.11", 1)
	if err := os.WriteFile(kevPath, []byte(same), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kevPath, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	st := GetStatus(dir)
	if st.KEVVersion != "2026.11.10" {
		t.Fatalf("ファイルが変わっていないのに読み直した: %+v", st)
	}
	// 返した値を書き換えても、持っている結果に響かない。
	*st.KEVFetchedAt = time.Time{}
	if st := GetStatus(dir); st.KEVFetchedAt == nil || st.KEVFetchedAt.IsZero() {
		t.Fatalf("持っている結果が書き換わった: %+v", st)
	}

	// 更新日時が変われば読み直す。
	later := fi.ModTime().Add(time.Minute)
	if err := os.Chtimes(kevPath, later, later); err != nil {
		t.Fatal(err)
	}
	if st := GetStatus(dir); st.KEVVersion != "2026.11.11" {
		t.Fatalf("更新日時が変わったのに読み直さない: %+v", st)
	}

	// ファイルを消せば、未取得になる。
	if err := os.Remove(kevPath); err != nil {
		t.Fatal(err)
	}
	if st := GetStatus(dir); st.KEVVersion != "" || st.KEVFetchedAt != nil || st.EPSSDate == "" {
		t.Fatalf("消したのに残っている: %+v", st)
	}
}

// ファイルがあるのに読めなかった結果は持たず、読めるようになったら（ファイルの更新日時と大きさが同じでも）読み直す。
func TestGetStatusCacheSkipsReadFailure(t *testing.T) {
	dir := t.TempDir()
	writeData(t, dir, sampleEPSS, sampleKEV)
	kevPath := filepath.Join(dir, kevFile)
	fi, err := os.Stat(kevPath)
	if err != nil {
		t.Fatal(err)
	}
	// 同じ大きさの、JSON でない中身にする（読み込みに失敗する）。
	broken := strings.Repeat("x", int(fi.Size()))
	if err := os.WriteFile(kevPath, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kevPath, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if st := GetStatus(dir); st.KEVVersion != "" {
		t.Fatalf("壊れた KEV を読めた: %+v", st)
	}
	// 中身を戻す（大きさと更新日時は同じ）。失敗した結果を持っていなければ、読み直して版が出る。
	if err := os.WriteFile(kevPath, []byte(sampleKEV), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kevPath, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if st := GetStatus(dir); st.KEVVersion != "2026.11.10" {
		t.Fatalf("読めなかった結果を持ち続けている: %+v", st)
	}
}
