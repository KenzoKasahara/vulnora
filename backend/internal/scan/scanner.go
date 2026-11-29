package scan

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

//go:embed rules
var rulesFS embed.FS

// ErrNoSource はスキャン対象のファイルが無いことを表す。
var ErrNoSource = errors.New("スキャン対象のファイルがありません。先にアップロードしてください")

// ErrSourceChanged は、スキャンのあとにソースが変わったため、再実行できないことを表す（Issue #54）。
var ErrSourceChanged = errors.New("スキャンのあとにソース（アップロード）が変わったため、再実行できません。新しくスキャンしてください")

// ErrSourceUnknown は、対象のソースを記録していない古いスキャンのため、再実行できないことを表す。
var ErrSourceUnknown = errors.New("このスキャンは再実行に対応する前のものです。新しくスキャンしてください")

// ErrScanActive は同じプロジェクトでスキャンが実行中であることを表す。
var ErrScanActive = store.ErrScanActive

// Scanner はスキャンの受付と、アプリ内ワーカーでの実行を行う。同時実行数は1。
type Scanner struct {
	Store      *store.Store
	WS         *workspace.Workspace
	Runner     Runner
	DockerPath string
	// DataVolume はアプリをコンテナで動かすときの、データ保存先の名前付きボリューム。空ならバインドマウントを使う。
	DataVolume string
	Limits     Limits
	Log        *slog.Logger

	images map[string]string
	wake   chan struct{}
	fpKey  []byte     // 検出結果の識別子（fingerprint）の鍵
	pdfMu  sync.Mutex // PDF の変換を1つずつにする
	spdxMu sync.Mutex // SBOM の SPDX への変換を1つずつにする（Issue #126）

	imageCache imageCache // イメージの有無の結果（Issue #218）
}

// NewScanner は Scanner を作る。
func NewScanner(st *store.Store, ws *workspace.Workspace, dockerPath string, log *slog.Logger) (*Scanner, error) {
	images, err := Images()
	if err != nil {
		return nil, err
	}
	key, err := LoadOrCreateFingerprintKey(ws.FingerprintKeyPath())
	if err != nil {
		return nil, err
	}
	return &Scanner{
		Store: st, WS: ws, Runner: ExecRunner{}, DockerPath: dockerPath, Limits: DefaultLimits, Log: log,
		images: images, wake: make(chan struct{}, 1), fpKey: key,
	}, nil
}

// WriteRules は同梱ルールをデータ保存先に書き出す。起動のたびに上書きし、改変されたものを使わない。
func WriteRules(ws *workspace.Workspace) error {
	dst := ws.RulesDir()
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	return fs.WalkDir(rulesFS, "rules", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("rules", filepath.FromSlash(p))
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, workspace.DirPerm)
		}
		b, err := rulesFS.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, workspace.FilePerm)
	})
}

// Enqueue はスキャンを受け付ける。実行はワーカーが行う。
func (s *Scanner) Enqueue(ctx context.Context, projectID int64) (int64, error) {
	active, err := s.Store.HasActiveScan(ctx, projectID)
	if err != nil {
		return 0, err
	}
	if active {
		return 0, ErrScanActive
	}
	key, err := s.sourceKey(projectID)
	if err != nil {
		return 0, err
	}
	if key == "" {
		return 0, ErrNoSource
	}
	// プロジェクトのスキャンの条件をスキャンに写し、選んだツールのタスクだけを作る（Issue #248）。
	// 受け付けたあとにプロジェクトの条件が変わっても、このスキャン（と、その再実行）は写した条件を使う。
	raw, err := s.Store.ScanScope(ctx, projectID)
	if err != nil {
		return 0, err
	}
	sc, scope, err := runScope(raw)
	if err != nil {
		s.Log.Error("decode scan scope", "projectId", projectID, "err", err)
		return 0, ErrInvalidScope
	}
	var tasks []store.NewTask
	for _, t := range Tools() {
		if sc.HasTool(t.Category) {
			tasks = append(tasks, store.NewTask{Tool: t.Name, Category: t.Category, Image: s.images[t.Name]})
		}
	}
	id, err := s.Store.CreateScanRunFor(ctx, projectID, key, scope, tasks)
	if err != nil {
		return 0, err
	}
	s.wakeWorker()
	return id, nil
}

func (s *Scanner) wakeWorker() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// sourceKey は、いまのスキャン対象を表す文字列を返す。アップロードごとの展開先（u<uploadID>）の名前を並べたもの。
// アップロードは展開したあと書き換えず、置き換えると ID が変わるので、名前の並びが同じなら中身も同じ。対象が無ければ空。
func (s *Scanner) sourceKey(projectID int64) (string, error) {
	entries, err := os.ReadDir(s.WS.SourceDir(projectID))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return strings.Join(names, ","), nil
}

// Retry は、終わったスキャンの失敗したツールだけをやり直すよう受け付ける（Issue #54）。実行はワーカーが行う。
// 成功したツールの結果はそのまま残す。スキャンのあとにソースが変わっていたら断る。やり直すツールの数を返す。
func (s *Scanner) Retry(ctx context.Context, runID int64) (int, error) {
	run, err := s.Store.GetScanRun(ctx, runID)
	if err != nil {
		return 0, err
	}
	active, err := s.Store.HasActiveScan(ctx, run.ProjectID)
	if err != nil {
		return 0, err
	}
	if active {
		return 0, ErrScanActive
	}
	if !slices.ContainsFunc(run.Tasks, func(t store.ScanTask) bool { return t.Status == store.StatusFailed }) {
		return 0, store.ErrNothingToRetry
	}
	// 再照合（Issue #76）で SCA だけが失敗したときは、コードを読まないので、ソースが変わっていてもやり直せる。
	needsSource := run.Kind != store.KindRecheck || slices.ContainsFunc(run.Tasks, func(t store.ScanTask) bool {
		return t.Status == store.StatusFailed && t.Category != CategorySCA
	})
	if needsSource {
		if run.SourceKey == "" {
			return 0, ErrSourceUnknown
		}
		key, err := s.sourceKey(run.ProjectID)
		if err != nil {
			return 0, err
		}
		if key != run.SourceKey {
			return 0, ErrSourceChanged
		}
	}
	n, err := s.Store.RetryScanRun(ctx, runID)
	if err != nil {
		return 0, err
	}
	s.wakeWorker()
	return n, nil
}

// Recheck は、プロジェクトの最も新しい終わったスキャンを元に、SBOM と脆弱性 DB の照合だけをやり直すよう受け付ける（Issue #76）。
// 実行はワーカーが行う。コードは読み直さず、SAST・Secrets・IaC の結果は元のスキャンから引き継ぐ。
// 新しいスキャンとして記録し、元のスキャンは書き換えない。元のスキャンに SBOM が無ければ store.ErrNoSBOM。
func (s *Scanner) Recheck(ctx context.Context, projectID int64) (int64, error) {
	baseID, err := s.Store.LatestFinishedScan(ctx, projectID)
	if err != nil {
		return 0, err
	}
	if baseID == 0 {
		return 0, store.ErrNoSBOM
	}
	// 記録はあるのにファイルが無い（手で消したなど）か、通常のファイルでない（シンボリックリンクなど）ときは、受け付けない（Issue #163）。
	if info, err := os.Lstat(s.SBOMPath(projectID, baseID)); err != nil || !info.Mode().IsRegular() {
		return 0, store.ErrNoSBOM
	}
	sca := sbomMatchTool()
	id, err := s.Store.CreateRecheckRun(ctx, baseID, sca.Name, s.images[sca.Name])
	if err != nil {
		return 0, err
	}
	s.wakeWorker()
	return id, nil
}

// sbomMatchTool は、SBOM を脆弱性 DB と照合するツール（Tools の SCA）を返す。
func sbomMatchTool() Tool {
	tools := Tools()
	return tools[slices.IndexFunc(tools, func(t Tool) bool { return t.Category == CategorySCA })]
}

// SBOMPath は、スキャンが残した SBOM のパス。再照合のスキャンでは、元のスキャンから写したもの。
func (s *Scanner) SBOMPath(projectID, runID int64) string {
	return filepath.Join(s.WS.RunDir(projectID, runID), sbomMatchTool().Name, SBOMFile)
}

// Run はワーカーを動かす。ctx が終わるまで戻らない。
func (s *Scanner) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for {
			id, err := s.Store.NextQueuedScan(ctx)
			if err != nil {
				if ctx.Err() == nil {
					s.Log.Error("next queued scan", "err", err)
				}
				break
			}
			if id == 0 {
				break
			}
			s.execute(ctx, id)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *Scanner) execute(ctx context.Context, runID int64) {
	log := s.Log.With("scanRunId", runID)
	run, err := s.Store.GetScanRun(ctx, runID)
	if err != nil {
		log.Error("load scan run", "err", err)
		return
	}
	if err := s.Store.StartScanRun(ctx, runID); err != nil {
		log.Error("start scan run", "err", err)
		return
	}
	log.Info("scan started", "projectId", run.ProjectID)

	outDir := s.WS.RunDir(run.ProjectID, runID)
	if err := os.MkdirAll(outDir, workspace.DirPerm); err != nil {
		s.finish(ctx, log, runID, store.StatusFailed, "出力先を作れません")
		return
	}

	// 識別子を付けられないときも、スキャン自体は続ける（その回の検出結果にはステータスを付けられない）。
	fp, err := NewFingerprinter(s.fpKey, s.WS.SourceDir(run.ProjectID))
	switch {
	case err == nil:
		defer fp.Close()
	case run.Kind == store.KindRecheck:
		// 再照合はコードを読まない。スキャン対象が消えていても、SCA の識別子は付けられる。
		fp = NewSCAFingerprinter(s.fpKey)
	default:
		log.Error("open source for fingerprint", "err", err)
		fp = nil
	}

	boost := s.newBooster(ctx, log, run)

	// 条件にパスがあれば、条件に合うファイルだけを並べた木をスキャン対象にする（Issue #248）。
	// 再照合はコードを読まないので作らない。再実行では、写した条件とソース（source_key で確かめ済み）から作り直す。
	// 木は、スキャンを終わりにする（版を削除できるようになる）前に消す。終了処理の途中で止まったときのために defer でも消す。
	source := s.WS.SourceDir(run.ProjectID)
	removeScoped := func() {}
	if run.Kind != store.KindRecheck {
		scoped, msg := s.prepareScopedSource(log, run)
		if msg != "" {
			// ツールを動かさずに失敗にする。待機中のタスクも失敗にして、あとで再実行できるようにする。
			if _, err := s.Store.FailQueuedTasks(ctx, runID, msg); err != nil {
				log.Error("fail queued tasks", "err", err)
			}
			s.finish(ctx, log, runID, store.StatusFailed, msg)
			return
		}
		if scoped != "" {
			removeScoped = func() {
				// エラーはパスを含むので出さない。残っても、版の削除のときと次の起動のときに消す。
				if err := os.RemoveAll(scoped); err != nil {
					log.Warn("remove scoped source")
				}
			}
			defer removeScoped()
			source = scoped
		}
	}

	tools := Tools()
	failed, succeeded := 0, 0
	for _, task := range run.Tasks {
		idx := slices.IndexFunc(tools, func(t Tool) bool { return t.Name == task.Tool })
		if idx < 0 {
			continue
		}
		// 再実行（Issue #54）では、成功済みのツールは実行せず、結果をそのまま使う。
		if task.Status == store.StatusSucceeded {
			succeeded++
			continue
		}
		// 再照合（Issue #76）では、SCA 以外のツールは元のスキャンの結果を写してあり、実行しない。
		// 元のスキャンで失敗していたツールは、失敗のまま数える（再実行で queued に戻したものだけを実行する）。
		if run.Kind == store.KindRecheck && tools[idx].Category != CategorySCA && task.Status == store.StatusFailed {
			failed++
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if s.runTask(ctx, log, run, task, tools[idx], source, outDir, fp, boost) {
			succeeded++
		} else {
			failed++
		}
	}

	if ctx.Err() != nil {
		// 終了処理中。再起動時に FailInterruptedScans が failed にする。
		return
	}
	removeScoped()
	switch {
	case failed == 0:
		s.finish(ctx, log, runID, store.StatusSucceeded, "")
	case succeeded == 0:
		s.finish(ctx, log, runID, store.StatusFailed, "すべてのツールが失敗しました")
	default:
		s.finish(ctx, log, runID, store.StatusPartial, "一部のツールが失敗しました。失敗したツールの検出結果は含まれていません")
	}
}

// prepareScopedSource は、スキャンの条件にパスがあれば、条件に合うファイルだけの木を作ってそのパスを返す（Issue #248）。
// 条件にパスがなければ空を返す。作れないときと、合うファイルが1つもないときは、利用者向けの理由を返す。
// ファイルは、受け付けたときに写した正規表現で選ぶ。差分の SQL と同じ正規表現なので、版を上げて変換が変わってもずれない。
func (s *Scanner) prepareScopedSource(log *slog.Logger, run store.ScanRun) (dir, msg string) {
	if run.ScopeIncludeRe == "" && run.ScopeExcludeRe == "" {
		return "", ""
	}
	m, err := scanscope.NewMatcherFromRegexps(run.ScopeIncludeRe, run.ScopeExcludeRe)
	if err != nil {
		log.Error("compile scan scope", "err", err)
		return "", "スキャンの条件を読めません"
	}
	dir = s.WS.ScopedSourceDir(run.ProjectID, run.ID)
	projectDir := s.WS.ProjectDir(run.ProjectID)
	srcRel, err1 := filepath.Rel(projectDir, s.WS.SourceDir(run.ProjectID))
	dstRel, err2 := filepath.Rel(projectDir, dir)
	if err := errors.Join(err1, err2); err != nil {
		log.Error("scoped source path", "err", err)
		return "", "条件に合うファイルを用意できませんでした"
	}
	n, err := buildScopedTree(projectDir, srcRel, dstRel, m)
	if err == nil && n == 0 {
		err = errNoScopedFiles
	}
	if err != nil {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			log.Warn("remove scoped source")
		}
		if errors.Is(err, errNoScopedFiles) {
			return "", err.Error()
		}
		// ファイルのパスは顧客の情報を含みうるので、ログには失敗した操作の名前だけを残す。
		op := "walk"
		var pe *fs.PathError
		var le *os.LinkError
		switch {
		case errors.As(err, &pe):
			op = pe.Op
		case errors.As(err, &le):
			op = le.Op
		}
		log.Error("build scoped source", "op", op)
		return "", "条件に合うファイルを用意できませんでした"
	}
	log.Info("scoped source prepared", "files", n)
	return dir, ""
}

func (s *Scanner) finish(ctx context.Context, log *slog.Logger, runID int64, status, msg string) {
	if err := s.Store.FinishScanRun(ctx, runID, status, msg); err != nil {
		log.Error("finish scan run", "err", err)
	}
	log.Info("scan finished", "status", status)
	s.prune(ctx, log, runID)
}

// prune は、スキャンが終わったときに、そのプロジェクトの新しい store.ScanRetention 件より古いスキャンを消す（Issue #115）。
// DB の行（検出結果、AI の解析と判定を含む）を消してから、生出力のディレクトリを消す。
// 失敗してもスキャンの結果には影響しないので、ログに残すだけにする（次にスキャンが終わったときに、また消す）。
func (s *Scanner) prune(ctx context.Context, log *slog.Logger, runID int64) {
	run, err := s.Store.GetScanRun(ctx, runID)
	if err != nil {
		log.Error("prune: get scan run", "err", err)
		return
	}
	ids, err := s.Store.PruneScanRuns(ctx, run.ProjectID, store.ScanRetention, runID)
	if err != nil {
		log.Error("prune scan runs", "err", err)
		return
	}
	if len(ids) == 0 {
		return
	}
	for _, id := range ids {
		if err := s.WS.RemoveRun(run.ProjectID, id); err != nil {
			log.Warn("prune: remove run output", "pruneRunId", id, "err", err)
		}
	}
	// 監査ログには、消したことと件数・スキャンの番号だけを残す（検出の内容は残さない）。
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = strconv.FormatInt(id, 10)
	}
	if err := s.Store.AddAuditLog(ctx, "scan.prune", "project", run.ProjectID, fmt.Sprintf("%d件: %s", len(ids), strings.Join(strs, ","))); err != nil {
		log.Error("prune: audit log", "err", err)
	}
	log.Info("pruned old scans", "projectId", run.ProjectID, "count", len(ids))
}

// runTask はツールを1つ実行して結果を保存する。成功したら true。
// source はスキャン対象のルート（条件のあるスキャンでは、条件に合うファイルだけを並べた木）。
func (s *Scanner) runTask(ctx context.Context, log *slog.Logger, run store.ScanRun, task store.ScanTask, tool Tool, source, outDir string, fp *Fingerprinter, boost *booster) bool {
	projectID, runID := run.ProjectID, run.ID
	log = log.With("tool", tool.Name)
	if err := s.Store.StartScanTask(ctx, task.ID); err != nil {
		log.Error("start task", "err", err)
		return false
	}
	fail := func(exit *int, msg string) bool {
		if err := s.Store.FinishScanTask(ctx, task.ID, store.StatusFailed, exit, 0, msg); err != nil {
			log.Error("finish task", "err", err)
		}
		log.Warn("tool failed", "reason", msg)
		return false
	}

	toolOut := filepath.Join(outDir, tool.Name)
	// 再実行のとき、前回の出力ファイルを今回の結果として読まないよう、出力先を作り直す。
	if err := os.RemoveAll(toolOut); err != nil {
		return fail(nil, "出力先を作れません")
	}
	if err := os.MkdirAll(toolOut, workspace.DirPerm); err != nil {
		return fail(nil, "出力先を作れません")
	}
	if tool.NeedsCache {
		if empty, _ := dirEmpty(s.WS.TrivyCacheDir()); empty {
			return fail(nil, "脆弱性DBがありません。`vulnora update-db` を実行してください")
		}
	}

	mounts := Mounts{
		Source:  source,
		Out:     toolOut,
		Rules:   s.WS.RulesDir(),
		Cache:   s.WS.TrivyCacheDir(),
		Volume:  s.DataVolume,
		DataDir: s.WS.Root,
	}
	tctx, cancel := context.WithTimeout(ctx, s.Limits.Timeout)
	defer cancel()

	// SCA は、先に SBOM を出力先に用意する（Issue #76）。全体のスキャンではコードから作り、再照合では元のスキャンのものを写す。
	if tool.Category == CategorySCA {
		if msg, exit := s.prepareSBOM(tctx, run, task, toolOut, mounts); msg != "" {
			return fail(exit, msg)
		}
	}

	args, err := DockerArgs(tool, task.Image, mounts, s.Limits, ContainerUser())
	if err != nil {
		return fail(nil, "マウントの設定が不正です")
	}
	res, err := RunContainer(tctx, s.Runner, s.DockerPath, args)
	// stderr には対象コードの断片が含まれうるため、DB やログには出さず、ワークスペースにだけ残す。
	_ = os.WriteFile(filepath.Join(toolOut, "stderr.log"), []byte(res.Stderr), workspace.FilePerm)
	if err != nil {
		return fail(nil, "ツールを実行できませんでした（Docker が起動しているか確認してください）")
	}
	exit := res.ExitCode
	if !slices.Contains(tool.OKExitCodes, exit) {
		msg := fmt.Sprintf("終了コード %d", exit)
		if exit == 125 {
			msg += "（イメージが無い可能性があります。`vulnora update-db` を実行してください）"
		}
		return fail(&exit, msg)
	}

	data, err := readResultFile(filepath.Join(toolOut, tool.OutFile))
	if errors.Is(err, fs.ErrNotExist) && tool.Name == "checkov" {
		// 対象に IaC ファイルが無いと、Checkov は結果ファイルを書かないことがある。
		data, err = nil, nil
	}
	if errors.Is(err, errFileTooLarge) {
		return fail(&exit, fmt.Sprintf("結果ファイルが大きすぎます（上限 %d MB）", maxResultBytes>>20))
	}
	if err != nil {
		return fail(&exit, "結果ファイルを読めません")
	}
	findings, err := Parse(tool.Name, data)
	if err != nil {
		return fail(&exit, "結果ファイルを解析できません")
	}
	for i := range findings {
		findings[i].ScanRunID = runID
		findings[i].ProjectID = projectID
	}
	if fp != nil {
		fp.Assign(findings)
	}
	// データが壊れていて読めないときも、スキャン自体は続ける（加点なしになる）。
	if err := boost.apply(findings); err != nil {
		log.Warn("EPSS・KEV のデータを読めません。加点なしで続けます", "err", err)
	}
	if err := s.Store.InsertFindings(ctx, findings); err != nil {
		log.Error("insert findings", "err", err)
		return fail(&exit, "検出結果を保存できません")
	}
	if err := s.Store.FinishScanTask(ctx, task.ID, store.StatusSucceeded, &exit, len(findings), ""); err != nil {
		log.Error("finish task", "err", err)
	}
	if tool.Category == CategorySCA {
		// 照合に成功したスキャンだけを、再照合の元にできるようにする。
		if err := s.Store.SetScanRunSBOM(ctx, runID); err != nil {
			log.Error("record sbom", "err", err)
		}
	}
	log.Info("tool succeeded", "findings", len(findings))
	return true
}

// prepareSBOM は、SCA の出力先（toolOut）に SBOM を用意する（Issue #76）。失敗したら利用者向けの理由を返す。
// 全体のスキャンでは、スキャン対象から Trivy で作る。再照合では、元のスキャンの SBOM を写す（コードは読まない）。
func (s *Scanner) prepareSBOM(ctx context.Context, run store.ScanRun, task store.ScanTask, toolOut string, mounts Mounts) (msg string, exit *int) {
	dst := filepath.Join(toolOut, SBOMFile)
	if run.Kind == store.KindRecheck {
		if run.BaseRunID == nil {
			return "元のスキャンが分かりません", nil
		}
		// 通常のファイルで、上限までのものだけを写す（Issue #163）。
		data, err := s.ReadSBOM(run.ProjectID, *run.BaseRunID)
		if errors.Is(err, errFileTooLarge) {
			return fmt.Sprintf("元のスキャンの SBOM が大きすぎます（上限 %d MB）", maxSBOMBytes>>20), nil
		}
		if err != nil {
			return "元のスキャンの SBOM がありません。新しくスキャンしてください", nil
		}
		if err := os.WriteFile(dst, data, workspace.FilePerm); err != nil {
			return "SBOM を用意できません", nil
		}
		return "", nil
	}
	args, err := DockerArgs(SBOMTool(), task.Image, mounts, s.Limits, ContainerUser())
	if err != nil {
		return "マウントの設定が不正です", nil
	}
	res, err := RunContainer(ctx, s.Runner, s.DockerPath, args)
	_ = os.WriteFile(filepath.Join(toolOut, "sbom-stderr.log"), []byte(res.Stderr), workspace.FilePerm)
	if err != nil {
		return "ツールを実行できませんでした（Docker が起動しているか確認してください）", nil
	}
	if code := res.ExitCode; code != 0 {
		m := fmt.Sprintf("SBOM を作れませんでした（終了コード %d）", code)
		if code == 125 {
			m += "（イメージが無い可能性があります。`vulnora update-db` を実行してください）"
		}
		return m, &code
	}
	if _, err := os.Stat(dst); err != nil {
		return "SBOM を作れませんでした", nil
	}
	return "", nil
}

// maxResultBytes は、ツールが書いた結果ファイルを読む大きさの上限（Issue #156）。SBOM（maxSBOMBytes）と揃える。
// テストで小さくできるよう、変数にしている。
var maxResultBytes int64 = 200 << 20

// errFileTooLarge は、読もうとしたファイルが上限を超えていることを表す。
var errFileTooLarge = errors.New("ファイルが大きすぎます")

// errNotRegular は、読もうとしたものが通常のファイルでない（シンボリックリンク、ディレクトリなど）ことを表す。
var errNotRegular = errors.New("通常のファイルではありません")

// readResultFile は、ツールが書いた結果ファイルを、maxResultBytes までだけ読む（readLimited）。
func readResultFile(path string) ([]byte, error) {
	return readLimited(path, maxResultBytes)
}

// readLimited は、ツールの出力やスキャンが残したファイルを読む（Issue #156、#163）。
// 通常のファイルでなければ（シンボリックリンクなど）errNotRegular を返して読まない。max を超えるものは errFileTooLarge。
// 開いたあとで大きくなっても、max を超えては読まない。Lstat のあとで別のファイルに入れ替わっていたら読まない。無いファイルは fs.ErrNotExist を返す。
func readLimited(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if info.Size() > max {
		return nil, errFileTooLarge
	}
	f, err := os.Open(path) //nolint:gosec // G304: ワークスペース内のパスと、コードで固定したファイル名で、利用者の入力を含まない
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Lstat と Open の間に入れ替えられていないかを、開いたものでも確かめる。
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(info, fi) {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errFileTooLarge
	}
	return data, nil
}

func dirEmpty(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true, err
	}
	return len(entries) == 0, nil
}
