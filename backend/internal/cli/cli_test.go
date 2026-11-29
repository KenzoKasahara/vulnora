package cli_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/cli"
	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/server"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/store/storetest"
	"github.com/KenzoKasahara/vulnora/backend/internal/upload"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

const (
	testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	poll      = 10 * time.Millisecond
)

type env struct {
	st   *store.Store
	ws   *workspace.Workspace
	port int
}

// newEnv は、実際のサーバーのハンドラ（認証、Host と Origin の検証を含む）を 127.0.0.1 の空きポートで動かす。
// スキャンのワーカーは動かさない。スキャンの結果は finishNext で作る。
func newEnv(t *testing.T) env {
	t.Helper()
	ctx := context.Background()
	ws, err := workspace.New(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc, err := scan.NewScanner(st, ws, "docker", log)
	if err != nil {
		t.Fatal(err)
	}
	an, err := ai.NewAnalyzer(ctx, st, ws, false, log)
	if err != nil {
		t.Fatal(err)
	}
	// テストは外に通信しない。手元の Ollama に問い合わせないよう、クラウドモデルは名前だけで判定する（Issue #131）。
	an.IsRemoteModel = nil
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s := &server.Server{Store: st, WS: ws, Scanner: sc, Analyzer: an, Ingester: upload.NewIngester(st, ws),
		Setup: auth.NewSetupCodes(ws.SetupCodePath(), time.Minute), Throttle: auth.NewThrottle(), Port: port, Log: log}
	// CLI は、画面で発行した API トークンで認証する（Issue #79）。ここでは、利用者とトークンを DB に直接作る。
	u, err := st.CreateUser(ctx, store.DefaultOrganizationID, "tester", "!", store.RoleAdmin, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(ctx, u.ID, "test", auth.HashToken(testToken), nil); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(s.Handler())
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		st.Close()
	})
	return env{st: st, ws: ws, port: port}
}

// addProject はプロジェクトを作り、スキャン対象（空のアップロードの展開先）を用意する。
func (e env) addProject(t *testing.T, name string) int64 {
	t.Helper()
	p, err := e.st.CreateProject(context.Background(), store.DefaultOrganizationID, store.ProjectInput{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ws.EnsureProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.ws.UploadSourceDir(p.ID, 1), 0o700); err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// finishNext は、待機中のスキャンが現れるのを待って、ワーカーの代わりに終わらせる。
// failed に名前のあるツールは失敗に、ほかの待機中のツールは成功にする。
func (e env) finishNext(t *testing.T, failed ...string) chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx := context.Background()
		var id int64
		for i := 0; id == 0; i++ {
			if i > 500 {
				t.Error("待機中のスキャンが現れない")
				return
			}
			time.Sleep(5 * time.Millisecond)
			id, _ = e.st.NextQueuedScan(ctx)
		}
		run, err := e.st.GetScanRun(ctx, id)
		if err != nil {
			t.Error(err)
			return
		}
		_ = e.st.StartScanRun(ctx, id)
		nFailed, nOK := 0, 0
		for _, task := range run.Tasks {
			if task.Status == store.StatusSucceeded {
				nOK++
				continue
			}
			if strings.Contains(strings.Join(failed, ","), task.Tool) {
				_ = e.st.FinishScanTask(ctx, task.ID, store.StatusFailed, nil, 0, "終了コード 2")
				nFailed++
			} else {
				_ = e.st.FinishScanTask(ctx, task.ID, store.StatusSucceeded, nil, 0, "")
				nOK++
			}
		}
		status := store.StatusSucceeded
		switch {
		case nFailed > 0 && nOK == 0:
			status = store.StatusFailed
		case nFailed > 0:
			status = store.StatusPartial
		}
		_ = e.st.FinishScanRun(ctx, id, status, "")
	}()
	return done
}

func TestProjects(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)

	var out bytes.Buffer
	if err := cli.Projects(ctx, c, &out); err != nil || !strings.Contains(out.String(), "プロジェクトはありません") {
		t.Fatalf("空の一覧: %q, err = %v", out.String(), err)
	}
	e.addProject(t, "顧客A")
	if _, err := e.st.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "顧客B", TargetDate: "2020-01-01"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cli.Projects(ctx, c, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ID", "顧客A", "顧客B", "2020-01-01（過ぎています）"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("一覧に %q が無い:\n%s", want, out.String())
		}
	}
}

// スキャンの開始、待機、再実行、状態の表示と、結果に応じた終了コード。
func TestScanWaitRetryStatus(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	pid := e.addProject(t, "p")

	// -wait なし: 受け付けて、すぐ戻る。
	var out bytes.Buffer
	code, err := cli.StartScan(ctx, c, &out, pid, false, poll)
	if err != nil || code != cli.ExitOK || !strings.Contains(out.String(), "スキャン #1 を受け付けました") {
		t.Fatalf("開始: code = %d, err = %v, out = %q", code, err, out.String())
	}
	// 実行中のプロジェクトでは、サーバーの理由をそのまま表示する。
	if code, err := cli.StartScan(ctx, c, io.Discard, pid, false, poll); code != cli.ExitError || err == nil || !strings.Contains(err.Error(), "実行中") {
		t.Fatalf("二重の開始: code = %d, err = %v", code, err)
	}
	<-e.finishNext(t, "trivy")

	// 状態の表示。終了コードはスキャンの結果によらない。
	out.Reset()
	if err := cli.Status(ctx, c, &out, 1); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"スキャン #1（プロジェクト 1）: 一部失敗", "trivy", "失敗", "終了コード 2", "semgrep", "成功", "検出: P0 0 / P1 0 / P2 0 / P3 0（合計 0）"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("状態に %q が無い:\n%s", want, out.String())
		}
	}

	// 再実行して待つ。もう一度失敗したら一部失敗の終了コード。
	done := e.finishNext(t, "trivy")
	out.Reset()
	code, err = cli.RetryScan(ctx, c, &out, 1, true, poll)
	<-done
	if err != nil || code != cli.ExitPartial || !strings.Contains(out.String(), "（2回目）") {
		t.Fatalf("再実行（失敗）: code = %d, err = %v, out = %q", code, err, out.String())
	}
	// 再実行が成功したら 0。
	done = e.finishNext(t)
	out.Reset()
	code, err = cli.RetryScan(ctx, c, &out, 1, true, poll)
	<-done
	if err != nil || code != cli.ExitOK || !strings.Contains(out.String(), "スキャン #1（プロジェクト 1）: 成功") || !strings.Contains(out.String(), "（3回目）") {
		t.Fatalf("再実行（成功）: code = %d, err = %v, out = %q", code, err, out.String())
	}
	// 失敗したツールが無ければ、再実行できない。
	if code, err := cli.RetryScan(ctx, c, io.Discard, 1, true, poll); code != cli.ExitError || err == nil || !strings.Contains(err.Error(), "再実行できるツールがありません") {
		t.Fatalf("成功したスキャンの再実行: code = %d, err = %v", code, err)
	}

	// 条件で絞っていないスキャンには、条件の行を出さない。
	if strings.Contains(out.String(), "条件:") {
		t.Errorf("条件なしのスキャンに条件の行がある:\n%s", out.String())
	}

	// 新しいスキャンを始めて待つ。すべて失敗なら失敗の終了コード。
	done = e.finishNext(t, "semgrep", "trivy", "gitleaks", "checkov")
	out.Reset()
	code, err = cli.StartScan(ctx, c, &out, pid, true, poll)
	<-done
	if err != nil || code != cli.ExitFailed || !strings.Contains(out.String(), "スキャン #2（プロジェクト 1）: 失敗") {
		t.Fatalf("失敗したスキャン: code = %d, err = %v, out = %q", code, err, out.String())
	}
}

// Issue #248: 条件で絞ったスキャンは、状態の表示に条件を1行で出す。パターンが多いときは個数だけにする。
func TestStatusShowsScope(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	pid := e.addProject(t, "p")
	raw := `{"include":["src/**"],"exclude":["a/","b/","c/","d/"],"tools":["sast","secrets"]}`
	if _, err := e.st.SetScanScope(ctx, pid, raw); err != nil {
		t.Fatal(err)
	}
	done := e.finishNext(t)
	var out bytes.Buffer
	if _, err := cli.StartScan(ctx, c, &out, pid, true, poll); err != nil {
		t.Fatal(err)
	}
	<-done
	want := "  条件: 対象 src/** ・ 除外 a/、b/、c/（ほか 1 個） ・ ツール SAST、Secrets\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("条件の行が無い:\n%s", out.String())
	}
}

func TestScanErrors(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	p, _ := e.st.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "ソースなし"})

	tests := []struct {
		name string
		run  func() error
		want string
	}{
		{"スキャン対象が無い", func() error { _, err := cli.StartScan(ctx, c, io.Discard, p.ID, true, poll); return err }, "スキャン対象のファイルがありません"},
		{"無いプロジェクト", func() error { _, err := cli.StartScan(ctx, c, io.Discard, 999, false, poll); return err }, ""},
		{"無いスキャンの状態", func() error { return cli.Status(ctx, c, io.Discard, 999) }, ""},
		{"無いスキャンの再実行", func() error { _, err := cli.RetryScan(ctx, c, io.Discard, 999, false, poll); return err }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			var ae *cli.APIError
			if !errors.As(err, &ae) || !strings.Contains(err.Error(), tt.want) || err.Error() == "" {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// firstWrite は、最初に書き込まれたときに done を閉じる io.Writer。
type firstWrite struct {
	once sync.Once
	done chan struct{}
}

func (w *firstWrite) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.done) })
	return len(p), nil
}

// 待っている間に中断しても（Ctrl+C）、スキャンは止めない。
// 時間で中断すると、スキャンを登録する要求の途中で切れることがあるので（Issue #67）、待ち始めたのを見てから中断する。
func TestWaitCanceled(t *testing.T) {
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	pid := e.addProject(t, "p")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &firstWrite{done: make(chan struct{})}
	go func() {
		<-out.done // 「スキャン #1: 待機中…」を表示した。登録の要求は終わっている
		cancel()
	}()
	code, err := cli.StartScan(ctx, c, out, pid, true, poll)
	if code != cli.ExitError || err == nil || !strings.Contains(err.Error(), "スキャンはサーバーで続いています") || !strings.Contains(err.Error(), "status -scan 1") {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	if run, _ := e.st.GetScanRun(context.Background(), 1); run.Status != store.StatusQueued {
		t.Fatalf("スキャンの状態 = %s", run.Status)
	}
}

// 状態を確かめる要求の最中に中断しても、要求の失敗ではなく、待つのをやめたことを伝える（Issue #67）。
func TestWaitCanceledDuringRequest(t *testing.T) {
	arrived := make(chan struct{})
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/projects/1/scans", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"id":7,"projectId":1,"status":"queued","tasks":[]}`)
	})
	mux.HandleFunc("GET /api/scans/7", func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(arrived) })
		<-r.Context().Done() // 応答を返さずに、中断されるまで待つ
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := cli.New(srv.Listener.Addr().(*net.TCPAddr).Port, testToken)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-arrived
		cancel()
	}()
	code, err := cli.StartScan(ctx, c, io.Discard, 1, true, time.Millisecond)
	if code != cli.ExitError || err == nil || !strings.Contains(err.Error(), "スキャンはサーバーで続いています") || !strings.Contains(err.Error(), "status -scan 7") {
		t.Fatalf("code = %d, err = %v", code, err)
	}
}

func TestSaveReport(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	pid := e.addProject(t, "顧客A")
	done := e.finishNext(t)
	if _, err := cli.StartScan(ctx, c, io.Discard, pid, true, poll); err != nil {
		t.Fatal(err)
	}
	<-done

	dir := t.TempDir()
	path := filepath.Join(dir, "report.md")
	// 既にあるファイルは置き換える。
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cli.SaveReport(ctx, c, &out, 1, "md", path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path) //nolint:gosec // G304: テストが t.TempDir() に作ったファイル
	if err != nil || !strings.HasPrefix(string(body), "---\nmarp: true\n") || !strings.Contains(string(body), "顧客A") {
		t.Fatalf("レポート = %.60q, err = %v", body, err)
	}
	if !strings.Contains(out.String(), "レポートを保存しました") {
		t.Fatalf("out = %q", out.String())
	}
	// レポートには検出結果が入るので、本人だけが読めるようにする（Windows では権限のビットが効かない）。
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("権限 = %v", fi.Mode().Perm())
	}

	// 失敗したときは、ファイルを作らず、一時ファイルも残さない。
	for name, tt := range map[string]struct {
		scan   int64
		format string
		path   string
	}{
		"無いスキャン":   {999, "md", filepath.Join(dir, "none.md")},
		"不正な形式":    {1, "html", filepath.Join(dir, "x.html")},
		"保存先の指定なし": {1, "md", ""},
		"無いディレクトリ": {1, "md", filepath.Join(dir, "no-such-dir", "r.md")},
	} {
		t.Run(name, func(t *testing.T) {
			if err := cli.SaveReport(ctx, c, io.Discard, tt.scan, tt.format, tt.path); err == nil {
				t.Fatal("エラーにならない")
			}
		})
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "report.md" {
		t.Fatalf("残ったファイル = %v", entries)
	}
}

func TestAuthAndConnection(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)

	// トークンが違えば、サーバーが拒否する。
	err := cli.Projects(ctx, cli.New(e.port, "wrong"), io.Discard)
	var ae *cli.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized || !strings.Contains(err.Error(), "API トークンが無効です") {
		t.Fatalf("誤ったトークン: %v", err)
	}

	// サーバーが起動していなければ、分かるエラーにする。
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	err = cli.Projects(ctx, cli.New(port, testToken), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "サーバーに接続できません") {
		t.Fatalf("起動していないサーバー: %v", err)
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	if _, err := cli.ReadToken(filepath.Join(dir, "token")); !errors.Is(err, cli.ErrNoToken) {
		t.Fatalf("無いファイル: %v", err)
	}
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ReadToken(path); !errors.Is(err, cli.ErrNoToken) {
		t.Fatalf("空のファイル: %v", err)
	}
	if err := os.WriteFile(path, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := cli.ReadToken(path); err != nil || got != testToken {
		t.Fatalf("got = %q, err = %v", got, err)
	}
	// 読むだけで、作らない。
	if _, err := os.Stat(filepath.Join(dir, "other")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ファイルを作った")
	}
}

// TestSetToken は、画面で発行した API トークンを保存して読み直せることと、形の違う値を見分けられることを確かめる（Issue #79）。
func TestSetToken(t *testing.T) {
	const good = "vln_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{"正しい形", good, true},
		{"接頭辞なし", strings.TrimPrefix(good, "vln_"), false},
		{"短い", good[:len(good)-1], false},
		{"16進数でない文字", good[:len(good)-1] + "g", false},
		{"大文字", strings.ToUpper(good), false},
		{"空", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cli.ValidToken(tt.token); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "cli-token")
	if err := cli.WriteToken(path, good); err != nil {
		t.Fatal(err)
	}
	if got, err := cli.ReadToken(path); err != nil || got != good {
		t.Fatalf("got = %q, err = %v", got, err)
	}
}

// 上限は internal/upload と同じ値（cli はほかの internal パッケージに依存しないため写して持つ。Issue #175）。
func TestPackLimitsMatchServer(t *testing.T) {
	if cli.MaxPackBytes != upload.MaxExtractBytes || cli.MaxPackFiles != upload.MaxExtractFiles || cli.MaxPackNameByte != upload.MaxFileNameBytes {
		t.Fatalf("cli: %d / %d / %d, upload: %d / %d / %d", cli.MaxPackBytes, cli.MaxPackFiles, cli.MaxPackNameByte,
			upload.MaxExtractBytes, upload.MaxExtractFiles, upload.MaxFileNameBytes)
	}
}

// ローカルのフォルダを取り込み、スキャンする（Issue #175）。既定で古い版を置き換え、フルパスはサーバーへ送らない。
func TestUploadAndScanDir(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	p, err := e.st.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "my-repo")
	for rel, body := range map[string]string{"app.py": "print(1)", "src/util.go": "package src", "node_modules/x/i.js": "x"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uploads := func() []store.Upload {
		t.Helper()
		items, _, err := e.st.ListUploads(ctx, p.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}

	var out bytes.Buffer
	u1, err := cli.UploadDir(ctx, c, &out, p.ID, dir, cli.PackOptions{}, true)
	if err != nil {
		t.Fatalf("取り込み: %v\n%s", err, out.String())
	}
	if u1.FileCount != 2 || !strings.Contains(out.String(), "取り込みました: アップロード #") {
		t.Fatalf("FileCount = %d, out = %q", u1.FileCount, out.String())
	}
	for rel, body := range map[string]string{"app.py": "print(1)", "src/util.go": "package src"} {
		b, err := os.ReadFile(filepath.Join(e.ws.UploadSourceDir(p.ID, u1.ID), filepath.FromSlash(rel)))
		if err != nil || string(b) != body {
			t.Errorf("%s: %q, err = %v", rel, b, err)
		}
	}
	items := uploads()
	if len(items) != 1 || items[0].OriginalName != "my-repo.tar.gz" || items[0].Kind != upload.KindTarGz {
		t.Fatalf("アップロード = %+v", items)
	}
	if strings.Contains(items[0].OriginalName, parent) {
		t.Fatal("フルパスがサーバーに送られた")
	}

	// 既定（置き換え）で取り込み直すと、古い版は消え、スキャン対象は1つのまま。
	u2, err := cli.UploadDir(ctx, c, io.Discard, p.ID, dir, cli.PackOptions{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if items := uploads(); len(items) != 1 || items[0].ID != u2.ID {
		t.Fatalf("置き換えたあと = %+v", items)
	}
	if _, err := os.Stat(e.ws.UploadSourceDir(p.ID, u1.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("古い版の展開先が残っている: %v", err)
	}
	// -keep-old（replace = false）なら残す。
	if _, err := cli.UploadDir(ctx, c, io.Discard, p.ID, dir, cli.PackOptions{}, false); err != nil {
		t.Fatal(err)
	}
	if n := len(uploads()); n != 2 {
		t.Fatalf("-keep-old のあと = %d 件", n)
	}
	// 2つ以上あれば、スキャンの前に知らせる（Issue #247）。スキャンは始める。
	out.Reset()
	if code, err := cli.StartScan(ctx, c, &out, p.ID, false, poll); err != nil || code != cli.ExitOK || !strings.Contains(out.String(), "アップロードが 2 件あり、まとめてスキャンします") {
		t.Fatalf("複数の版の警告: code = %d, err = %v, out = %q", code, err, out.String())
	}
	<-e.finishNext(t, "trivy")

	// 取り込んでからスキャンし、-wait で結果の終了コードを返す。
	done := e.finishNext(t, "trivy")
	out.Reset()
	code, err := cli.ScanDir(ctx, c, &out, p.ID, dir, cli.PackOptions{}, true, true, poll)
	<-done
	if err != nil || code != cli.ExitPartial || !strings.Contains(out.String(), "一部失敗") {
		t.Fatalf("code = %d, err = %v, out = %s", code, err, out.String())
	}
	if n := len(uploads()); n != 1 {
		t.Fatalf("スキャンの前に置き換える: %d 件", n)
	}
	if strings.Contains(out.String(), "まとめてスキャンします") {
		t.Fatalf("1つなのに複数の版の警告が出た: %s", out.String())
	}
}

// サーバーが断ったとき（スキャンの実行中、無いプロジェクト）は、その理由を表示する。サーバーには何も残らない。
func TestUploadDirRejected(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := cli.New(e.port, testToken)
	pid := e.addProject(t, "p")
	dir := t.TempDir()
	// 送り終える前にサーバーが断る場合も確かめるため、ある程度の大きさにする。
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.UploadDir(ctx, c, io.Discard, 999, dir, cli.PackOptions{}, true); err == nil {
		t.Fatal("無いプロジェクトに取り込めた")
	}
	if _, err := cli.StartScan(ctx, c, io.Discard, pid, false, poll); err != nil {
		t.Fatal(err)
	}
	_, err := cli.UploadDir(ctx, c, io.Discard, pid, dir, cli.PackOptions{}, true)
	var ae *cli.APIError
	if !errors.As(err, &ae) || !strings.Contains(err.Error(), "実行中") {
		t.Fatalf("スキャンの実行中: err = %v", err)
	}
	if items, _, _ := e.st.ListUploads(ctx, pid, 0, 100); len(items) != 0 {
		t.Fatalf("断ったのにアップロードが残った: %+v", items)
	}
}

// -dry-run は送らずに内訳を表示する。DryRunDir はサーバーに接続する手段を持たない。
func TestDryRunDir(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{"a.txt": "a", "src/b.go": "package b"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := cli.DryRunDir(context.Background(), &out, dir, cli.PackOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"送るファイル: 2 件", "（フォルダ直下）", "src/", "送っていません"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("表示に %q が無い:\n%s", want, out.String())
		}
	}
}
