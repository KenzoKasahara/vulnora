// Command vulnora はリポジトリのセキュリティ監査アプリ。
//
//	vulnora [serve] [-config path]   画面と API を起動する（①は 127.0.0.1。②は設定の listenAddr と publicURL。Issue #88）
//	vulnora update-db [-config path] スキャンツールのイメージ、Trivy の脆弱性DB、EPSS と KEV のデータを取得する（外部通信あり）
//	vulnora setup-url [-config path] 最初のアカウント（管理者）を作るための1回限りの URL を発行する（起動中のサーバーに対して使う）
//	vulnora reset-password -user EMAIL [-reset-totp] [-config path] 利用者のパスワードを仮のものに戻す（パスワードを忘れたとき。サーバーに入れる人が使う）。
//	                                 -reset-totp を付けると、多要素認証（TOTP）も解除する（認証アプリも復旧コードも失くしたとき）
//	vulnora set-token [-config path] 画面で発行した API トークンを標準入力から読み、CLI 用に保存する
//	vulnora version                  版を表示する（リリースのビルドで埋め込む。Issue #94）
//	vulnora rotate-secret-key -new-key-file PATH [-old-key-file PATH] [-config path]
//	                                 ②セルフホストで、秘密情報を暗号化する鍵を入れ替える（Issue #88）。サーバーを止めてから使う
//
// 次のコマンドは、起動中のサーバーの API を呼ぶ（Issue #57）。接続先は、①はこの PC の 127.0.0.1 だけ、②は設定の公開の URL（Issue #88）。
// 画面で発行した API トークンが要る（Issue #79）。環境変数 VULNORA_API_TOKEN か、`vulnora set-token` で保存したものを使う。
//
//	vulnora projects                          プロジェクトの一覧
//	vulnora scan -project ID [-wait]          スキャンを始める。-wait で終わるまで待つ
//	vulnora upload -project ID -dir PATH      ローカルのフォルダを tar.gz にして取り込む（Issue #175）。既定で古い版を置き換え、.gitignore に従う
//	                                          [-include-ignored] [-exclude PATTERN]... [-keep-old] [-dry-run]
//	vulnora scan -project ID -dir PATH [-wait] フォルダを取り込んでからスキャンを始める。upload と同じフラグを使える
//	vulnora recheck -project ID [-wait]       コードを読み直さず、SBOM と脆弱性DBの照合だけをやり直す（Issue #76）
//	vulnora status -scan ID                   スキャンの状態
//	vulnora retry -scan ID [-wait]            失敗したツールを再実行する
//	vulnora report -scan ID -o FILE [-format md|pdf]  レポートをファイルに保存する
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/cli"
	"github.com/KenzoKasahara/vulnora/backend/internal/config"
	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/server"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/upload"
	"github.com/KenzoKasahara/vulnora/backend/internal/web"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// commands はサブコマンドの名前。先頭の引数がこれ以外なら serve として扱う。
var commands = []string{"serve", "update-db", "setup-url", "login-url", "reset-password", "set-token", "rotate-secret-key", "version", "projects", "upload", "scan", "recheck", "status", "retry", "report"}

// version は版。リリースのビルドで -ldflags "-X main.version=v1.2.3" として埋め込む（infra/Dockerfile の dist ステージ）。
var version = "dev"

func main() {
	os.Exit(run())
}

// newLogger は設定の logFormat に合わせたロガーを返す（Issue #329）。json は1行1つの JSON（JSONL）、それ以外はテキスト。
// 値は config.Validate で確かめてあるので、ここでは json かどうかだけを見る。
func newLogger(w io.Writer, format string) *slog.Logger {
	if format == config.LogFormatJSON {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

// run はコマンドを実行して終了コードを返す。scan -wait と retry -wait は、スキャンの結果に応じた終了コードを返す（internal/cli）。
func run() int {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && slices.Contains(commands, args[0]) {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "", "設定ファイルのパス（既定: 環境変数 VULNORA_CONFIG、なければ OS のユーザー設定ディレクトリ/vulnora/config.json）")
	// CLI（Issue #57）のフラグ。使うコマンドにだけ定義する。
	var projectID, scanID int64
	var doWait bool
	var format, outPath, username string
	var resetTOTP bool
	var oldKeyFile, newKeyFile string
	// ローカルのフォルダの取り込み（Issue #175）。upload と scan で使う。
	var dir dirFlags
	addDirFlags := func() {
		fs.StringVar(&dir.path, "dir", "", "取り込むローカルのフォルダ。tar.gz にして送る（フルパスは送らず、名前にはフォルダ名だけを使う）")
		fs.BoolVar(&dir.opt.IncludeIgnored, "include-ignored", false, ".gitignore で無視されたファイルも送る（git が無いときは、ビルドの生成物の決まった一覧でも除かない）。.git はいつも除く")
		fs.Func("exclude", "送らないファイルかディレクトリ（何回でも指定できる）。名前だけ（*.min.js）はどの階層にも当たり、\"/\" を含むものはフォルダの中の相対パスと比べ、\"/\" で終わるものはディレクトリだけに当たる", func(s string) error {
			dir.opt.Excludes = append(dir.opt.Excludes, s)
			return nil
		})
		fs.BoolVar(&dir.keepOld, "keep-old", false, "古い版のアップロードを残す（既定では、取り込みに成功してから削除する）")
		fs.BoolVar(&dir.dryRun, "dry-run", false, "送らずに、送る予定の内容を表示する（サーバーに接続しない）")
	}
	switch cmd {
	case "rotate-secret-key":
		fs.StringVar(&newKeyFile, "new-key-file", "", "新しい鍵のファイル（32 バイトを16進数で。例: openssl rand -hex 32 > new-key）")
		fs.StringVar(&oldKeyFile, "old-key-file", "", "いまの鍵のファイル。省略すると、サーバーと同じ鍵（環境変数 VULNORA_SECRET_KEY か設定の secretKeyFile）を使う")
	case "reset-password":
		fs.StringVar(&username, "user", "", "パスワードを戻す利用者のメールアドレス")
		fs.BoolVar(&resetTOTP, "reset-totp", false, "多要素認証（TOTP）も解除する（認証アプリも復旧コードも失くしたとき）")
	case "upload":
		fs.Int64Var(&projectID, "project", 0, "取り込むプロジェクトの ID（`vulnora projects` で確認できる）")
		addDirFlags()
	case "scan":
		fs.Int64Var(&projectID, "project", 0, "スキャンするプロジェクトの ID（`vulnora projects` で確認できる）")
		fs.BoolVar(&doWait, "wait", false, "スキャンが終わるまで待つ。終了コードは 0（成功）、2（一部失敗）、3（失敗）")
		addDirFlags()
	case "recheck":
		fs.Int64Var(&projectID, "project", 0, "照合をやり直すプロジェクトの ID（`vulnora projects` で確認できる）")
		fs.BoolVar(&doWait, "wait", false, "照合が終わるまで待つ。終了コードは 0（成功）、2（一部失敗）、3（失敗）")
	case "retry":
		fs.Int64Var(&scanID, "scan", 0, "失敗したツールを再実行するスキャンの ID")
		fs.BoolVar(&doWait, "wait", false, "スキャンが終わるまで待つ。終了コードは 0（成功）、2（一部失敗）、3（失敗）")
	case "status":
		fs.Int64Var(&scanID, "scan", 0, "状態を表示するスキャンの ID")
	case "report":
		fs.Int64Var(&scanID, "scan", 0, "レポートを出力するスキャンの ID")
		fs.StringVar(&format, "format", "md", "レポートの形式（md か pdf）")
		fs.StringVar(&outPath, "o", "", "保存先のファイル")
	}
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "余分な引数があります: %s\n", fs.Arg(0))
		return cli.ExitError
	}

	if cmd == "version" {
		fmt.Println("vulnora", version)
		return cli.ExitOK
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "設定を読めません:", err)
		return cli.ExitError
	}
	// 既定のロガーにも入れ、slog の既定のロガーや標準の log を使う箇所も、同じ形式で出るようにする（Issue #329）。
	log := newLogger(os.Stderr, cfg.LogFormat)
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := cli.ExitOK
	switch cmd {
	case "update-db":
		err = runUpdate(ctx, cfg)
	case "setup-url":
		err = runSetupURL(ctx, cfg)
	case "login-url":
		// ログインの導入（Issue #79）で、共有のトークンと login-url は無くなった。
		err = errors.New("login-url は無くなりました。ブラウザで画面を開いてログインしてください。最初のアカウントを作る URL は `vulnora setup-url` で発行できます")
	case "reset-password":
		err = runResetPassword(ctx, cfg, username, resetTOTP)
	case "set-token":
		err = runSetToken(cfg, os.Stdin)
	case "rotate-secret-key":
		err = runRotateSecretKey(ctx, cfg, oldKeyFile, newKeyFile)
	case "serve":
		err = runServe(ctx, cfg, log)
	default:
		code, err = runCLI(ctx, cfg, cmd, projectID, scanID, doWait, format, outPath, dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		return cli.ExitError
	}
	return code
}

// runCLI は、起動中のサーバーの API を呼ぶコマンドを実行する（Issue #57）。
// 画面で発行した API トークンを、環境変数 VULNORA_API_TOKEN か、`vulnora set-token` で保存したファイルから読み、
// ①は 127.0.0.1 の設定のポートに、②は設定の公開の URL に接続する。
func runCLI(ctx context.Context, cfg config.Config, cmd string, projectID, scanID int64, doWait bool, format, outPath string, dir dirFlags) (int, error) {
	if dir.path == "" && (dir.dryRun || dir.keepOld || dir.opt.IncludeIgnored || len(dir.opt.Excludes) > 0) {
		return cli.ExitError, errors.New("-include-ignored、-exclude、-keep-old、-dry-run は -dir と一緒に使ってください")
	}
	// -dry-run はサーバーに接続しないので、プロジェクトとトークンは要らない。
	if dir.dryRun {
		return cli.ExitOK, cli.DryRunDir(ctx, os.Stdout, dir.path, dir.opt)
	}
	switch {
	case cmd == "upload" && dir.path == "":
		return cli.ExitError, errors.New("-dir で取り込むフォルダを指定してください")
	case (cmd == "scan" || cmd == "recheck" || cmd == "upload") && projectID <= 0:
		return cli.ExitError, errors.New("-project でプロジェクトの ID を指定してください（`vulnora projects` で確認できます）")
	case cmd != "scan" && cmd != "recheck" && cmd != "projects" && cmd != "upload" && scanID <= 0:
		return cli.ExitError, errors.New("-scan でスキャンの ID を指定してください")
	}
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return cli.ExitError, err
	}
	token := strings.TrimSpace(os.Getenv(cli.TokenEnv))
	if token == "" {
		if token, err = cli.ReadToken(ws.CLITokenPath()); err != nil {
			return cli.ExitError, err
		}
	}
	c := cli.New(cfg.Port, token)
	if pub := cfg.Public(); pub != nil {
		c = cli.NewURL(pub.String(), token)
	}
	switch cmd {
	case "projects":
		return cli.ExitOK, cli.Projects(ctx, c, os.Stdout)
	case "upload":
		_, err := cli.UploadDir(ctx, c, os.Stdout, projectID, dir.path, dir.opt, !dir.keepOld)
		if err != nil {
			return cli.ExitError, err
		}
		return cli.ExitOK, nil
	case "scan":
		if dir.path != "" {
			return cli.ScanDir(ctx, c, os.Stdout, projectID, dir.path, dir.opt, !dir.keepOld, doWait, cli.DefaultPollInterval)
		}
		return cli.StartScan(ctx, c, os.Stdout, projectID, doWait, cli.DefaultPollInterval)
	case "recheck":
		return cli.Recheck(ctx, c, os.Stdout, projectID, doWait, cli.DefaultPollInterval)
	case "retry":
		return cli.RetryScan(ctx, c, os.Stdout, scanID, doWait, cli.DefaultPollInterval)
	case "status":
		return cli.ExitOK, cli.Status(ctx, c, os.Stdout, scanID)
	default:
		return cli.ExitOK, cli.SaveReport(ctx, c, os.Stdout, scanID, format, outPath)
	}
}

// dirFlags は、ローカルのフォルダの取り込みのフラグ（Issue #175）。
type dirFlags struct {
	path    string
	opt     cli.PackOptions
	keepOld bool
	dryRun  bool
}

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		path = os.Getenv("VULNORA_CONFIG")
	}
	if path != "" {
		return config.Load(path, true)
	}
	p, err := config.DefaultPath()
	if err != nil {
		return config.Default()
	}
	return config.Load(p, false)
}

// setupTTL は、最初のアカウント用のコードの有効期間。
const setupTTL = 10 * time.Minute

// runSetupURL は、最初のアカウント（管理者）を作るための URL を発行して表示する。前のコードは無効になる。
// 起動中のサーバーとはデータ保存先のファイルを共有してコードを照合するため、サーバーを再起動しなくてよい。
func runSetupURL(ctx context.Context, cfg config.Config) error {
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, ws)
	if err != nil {
		return err
	}
	defer st.Close()
	if n, err := st.CountUsers(ctx); err != nil {
		return err
	} else if n > 0 {
		return errors.New("すでにアカウントがあります。ブラウザで画面を開いてログインしてください。パスワードを忘れたときは `vulnora reset-password -user メールアドレス` を使ってください")
	}
	code, err := auth.NewSetupCodes(ws.SetupCodePath(), setupTTL).Issue()
	if err != nil {
		return err
	}
	printSetupURL(cfg, code)
	return nil
}

// runResetPassword は、利用者のパスワードを仮のものに戻して表示する（要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
// メールの送信を持たないので、パスワードを忘れた管理者は、サーバー（①では PC）に入れる人がこれで戻す。
// その利用者のセッションはすべて失効し、次のログインでパスワードを変えるよう求める。
func runResetPassword(ctx context.Context, cfg config.Config, username string, resetTOTP bool) error {
	username = auth.NormalizeUsername(username)
	if username == "" {
		return errors.New("-user で、利用者のメールアドレスを指定してください")
	}
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, ws)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.GetUserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("その利用者はいません")
	}
	if err != nil {
		return err
	}
	password, err := auth.GeneratePassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, u.ID, hash, true, 0); err != nil {
		return err
	}
	// 誰が実行したかは分からないので、利用者の番号は付けない。
	if err := st.AddAuditLog(ctx, "auth.password_reset_cli", "user", u.ID, ""); err != nil {
		return err
	}
	if resetTOTP && (u.TOTPEnabled || u.TOTPSecret != "") {
		if err := st.DisableTOTP(ctx, u.ID); err != nil {
			return err
		}
		if err := st.AddAuditLog(ctx, "auth.totp_reset_cli", "user", u.ID, ""); err != nil {
			return err
		}
		fmt.Printf("\n%s の多要素認証（TOTP）を解除しました。ログインしたあと、設定の画面で登録し直せます。\n", u.Username)
	} else if u.TOTPEnabled {
		fmt.Printf("\n%s は多要素認証（TOTP）を有効にしています。認証アプリも復旧コードも無いときは、-reset-totp を付けて実行し直してください。\n", u.Username)
	}
	fmt.Printf("\n%s のパスワードを、次の仮のパスワードに戻しました。ログインすると、新しいパスワードへの変更を求められます。\n\n  %s\n\n", u.Username, password)
	fmt.Println("ログインの失敗が続いて待たされている場合は、待ち時間（最長 15 分）が過ぎてからログインしてください。")
	return nil
}

// runSetToken は、画面で発行した API トークンを r（標準入力）から読み、CLI 用に保存する。
// コマンドの引数では受け取らない（シェルの履歴や、ほかの利用者に見えるプロセスの一覧に残るため）。
func runSetToken(cfg config.Config, r io.Reader) error {
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "画面（設定 → API トークン）で発行したトークンを貼り付けて、Enter を押してください:")
	token, err := readTokenLine(r)
	if err != nil {
		return err
	}
	if !cli.ValidToken(token) {
		return errors.New("API トークンの形式が違います（" + auth.APITokenPrefix + " で始まる文字列です）")
	}
	if err := cli.WriteToken(ws.CLITokenPath(), token); err != nil {
		return err
	}
	fmt.Println("API トークンを保存しました:", ws.CLITokenPath())
	return nil
}

func runUpdate(ctx context.Context, cfg config.Config) error {
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	fmt.Println("スキャンツールのイメージ、Trivy の脆弱性DB、EPSS と KEV のデータを取得します（外部通信をします）。")
	// 片方が失敗しても、もう片方は取得する。
	dockerErr, intelErr := scan.UpdateAll(ctx, ws, cfg.DockerPath, cfg.DataVolume, scan.ExecRunner{}, os.Stdout)
	if intelErr == nil {
		fmt.Println("EPSS と KEV を更新しました（次のスキャンから使います）")
	}
	return errors.Join(dockerErr, intelErr)
}

// inContainer はコンテナの中で動いているかを返す。Docker はコンテナに /.dockerenv を作る。
func inContainer() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

// checkContainerOnly は、①でコンテナの中でだけ使える設定を、コンテナの外で使っていないかを確かめる。
//   - 0.0.0.0 での待ち受け。ホストで動かすときは 127.0.0.1 に限る（要件定義書 v4「ホスティング先」）
//   - credentialStore=sealed（Issue #445）。ホストで動かす①の API キーは OS の資格情報ストアに置く（要件定義書 15章「秘密情報の置き場所」）
//
// ②（mode=selfhost）は、設定の listenAddr で待ち受け（受け付ける Host は公開の URL だけ。Issue #88）、常に暗号化して DB に置く。
func checkContainerOnly(cfg config.Config, inContainer bool) error {
	if cfg.SelfHost() || inContainer {
		return nil
	}
	if cfg.ListenAddr == config.ListenContainer {
		return errors.New("listenAddr=0.0.0.0 はコンテナの中でだけ使えます。ホストで動かすときは 127.0.0.1 にしてください")
	}
	if cfg.CredentialStore == config.CredentialSealed {
		return errors.New("credentialStore=sealed はコンテナの中でだけ使えます。ホストで動かすときは credentialStore を消してください（API キーは OS の資格情報ストアに置きます）")
	}
	return nil
}

func runServe(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	if err := checkContainerOnly(cfg, inContainer()); err != nil {
		return err
	}
	ws, err := workspace.New(cfg.DataDir)
	if err != nil {
		return err
	}
	if err := scan.WriteRules(ws); err != nil {
		return fmt.Errorf("write rules: %w", err)
	}
	st, err := openStore(ctx, cfg, ws)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := checkOrphanProjectDirs(ctx, st, ws); err != nil {
		return err
	}
	if n, err := st.FailInterruptedScans(ctx); err != nil {
		return err
	} else if n > 0 {
		log.Warn("前回の実行中に止まったスキャンを failed にしました", "count", n)
	}
	// 条件のあるスキャン（Issue #248）で作った、条件に合うファイルだけの木が残っていたら消す。
	// 消せなくても起動は続ける（次のスキャンの前にも、そのスキャンの分は作り直す）。パスは出さない。
	if err := ws.RemoveScopedSources(); err != nil {
		log.Warn("スキャンの一時ファイルを消せませんでした")
	}
	if n, err := st.FailInterruptedAnalyses(ctx); err != nil {
		return err
	} else if n > 0 {
		log.Warn("前回の実行中に止まった AI 解析を failed にしました", "count", n)
	}
	if n, err := st.FailInterruptedJudgements(ctx); err != nil {
		return err
	} else if n > 0 {
		log.Warn("前回の実行中に止まった優先度の判定を failed にしました", "count", n)
	}
	if n, err := st.ExpireExceptions(ctx); err != nil {
		return err
	} else if n > 0 {
		log.Info("有効期限を過ぎた例外を未対応に戻しました", "count", n)
	}
	// ログインの導入（Issue #79）より前の、共有のトークンとログインコードのファイルは、もう使わないので消す。
	for _, p := range []string{ws.LegacyTokenPath(), ws.LegacyLoginCodePath()} {
		if err := os.Remove(p); err == nil {
			log.Info("使わなくなった共有トークンのファイルを消しました", "path", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if n, err := st.DeleteStaleSessions(ctx, server.SessionIdleTimeout); err != nil {
		return err
	} else if n > 0 {
		log.Info("期限の切れたセッションを消しました", "count", n)
	}
	// 利用者がまだいなければ、最初のアカウント（管理者）を作るための1回限りの URL を出す。
	users, err := st.CountUsers(ctx)
	if err != nil {
		return err
	}
	// TOTP のキー（②と credentialStore=sealed では外部 AI の API キーも）を暗号化して DB に置くための鍵（Issue #81、#88、#445）。
	secretKey, err := loadSecretKey(cfg, ws)
	if err != nil {
		return err
	}
	creds, err := credentialStore(ctx, cfg, ws, st, secretKey)
	if err != nil {
		return err
	}
	if err := removeLegacyGitTokens(ctx, st, creds, log); err != nil {
		return err
	}
	setup := auth.NewSetupCodes(ws.SetupCodePath(), setupTTL)
	var setupCode string
	if users == 0 {
		if setupCode, err = setup.Issue(); err != nil {
			return err
		}
	}
	scanner, err := scan.NewScanner(st, ws, cfg.DockerPath, log)
	if err != nil {
		return err
	}
	scanner.DataVolume = cfg.DataVolume
	analyzer, err := ai.NewAnalyzer(ctx, st, ws, inContainer(), log)
	if err != nil {
		return err
	}
	// 外部 AI の API キーは、この保存先に置く（Issue #101）。
	analyzer.Secrets = creds
	analyzer.SecretsKind = credential.KindOf(creds)

	ingester := upload.NewIngester(st, ws)

	srv := &server.Server{
		Store: st, WS: ws, Scanner: scanner, Analyzer: analyzer, Ingester: ingester, Credentials: creds,
		Setup: setup, SecretKey: secretKey, Throttle: auth.NewThrottle(), Port: cfg.Port, Web: web.FS(), Log: log,
		PublicURL: cfg.Public(),
	}
	// ①の待ち受けは 127.0.0.1 のみ（要件定義書 v4「ホスティング先」「CORS・CSRF対策」）。コンテナ内だけ 0.0.0.0 を許す。
	// どちらの場合も、受け付ける Host ヘッダーは 127.0.0.1:{port} と localhost:{port} だけ。②は公開の URL のホストだけ。
	listenAddr := net.JoinHostPort(cfg.ListenAddr, strconv.Itoa(cfg.Port))
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return err
	}
	if cfg.SelfHost() {
		log.Info("セルフホストで動いています。TLS はリバースプロキシで終端し、Host ヘッダーは公開の名前のまま渡してください", "publicURL", baseURL(cfg))
	} else if cfg.ListenAddr == config.ListenContainer {
		log.Warn("コンテナ内で 0.0.0.0 に待ち受けています。ホストへの公開は 127.0.0.1:{port}:{port} に限ってください", "port", cfg.Port)
	}
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// アップロードは最大 2GB のため ReadTimeout は設けない。本文を読む時間の上限は、経路ごとに server.bodyReadDeadline で付ける（Issue #362）。
		// net/http 自身のエラー（ハンドラーの panic など）を、同じ形式の ERROR で出す。
		// 指定しないと標準の log に書かれ、SetDefault のあとは INFO になる（Issue #329）。
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelError),
	}

	workerCtx, cancelWorker := context.WithCancel(ctx)
	done := make(chan struct{})
	aiDone := make(chan struct{})
	go func() {
		scanner.Run(workerCtx)
		close(done)
	}()
	go func() {
		analyzer.Run(workerCtx)
		close(aiDone)
	}()

	fmt.Println("\nvulnora を起動しました。")
	if users == 0 {
		printSetupURL(cfg, setupCode)
		fmt.Println("URL が失効したら `vulnora setup-url`（Docker では `docker compose -f infra/compose.yaml exec vulnora vulnora setup-url`）で発行し直せます。")
	} else {
		fmt.Printf("\n次の URL をブラウザで開いて、ログインしてください:\n\n  %s/\n\n", baseURL(cfg))
	}
	log.Info("listening", "version", version, "addr", listenAddr, "dataDir", ws.Root, "dataVolume", cfg.DataVolume)

	errCh := make(chan error, 1)
	go func() { errCh <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			cancelWorker()
			return err
		}
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(shutdownCtx)
	cancelWorker()
	<-done
	<-aiDone
	return nil
}
