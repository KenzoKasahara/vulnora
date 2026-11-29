package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// 終了コード。スケジューラーなどから、スキャンの結果を判定できるようにする。
const (
	ExitOK      = 0 // 成功
	ExitError   = 1 // コマンドのエラー（接続できない、入力が不正など）
	ExitPartial = 2 // スキャンが一部失敗で終わった
	ExitFailed  = 3 // スキャンが失敗で終わった
)

// DefaultPollInterval は、-wait でスキャンの状態を取り直す間隔。
const DefaultPollInterval = 3 * time.Second

// filePerm は本人だけが読み書きできる権限。レポートには検出結果が入る。
const filePerm = 0o600

var statusLabel = map[string]string{
	statusQueued:    "待機中",
	statusRunning:   "実行中",
	statusSucceeded: "成功",
	statusPartial:   "一部失敗",
	statusFailed:    "失敗",
}

func label(status string) string {
	if l, ok := statusLabel[status]; ok {
		return l
	}
	return status
}

// exitCode はスキャンの状態に対応する終了コードを返す。終わっていないスキャンは ExitOK。
func exitCode(s Scan) int {
	switch s.Status {
	case statusPartial:
		return ExitPartial
	case statusFailed:
		return ExitFailed
	default:
		return ExitOK
	}
}

// Projects はプロジェクトの一覧を表示する。
func Projects(ctx context.Context, c *Client, out io.Writer) error {
	items, total, err := c.Projects(ctx)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Fprintln(out, "プロジェクトはありません。画面で作成してください。")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\t名前\t目標日")
	for _, p := range items {
		target := p.TargetDate
		switch {
		case target == "":
			target = "—"
		case p.TargetOverdue:
			target += "（過ぎています）"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\n", p.ID, p.Name, target)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if total > len(items) {
		fmt.Fprintf(out, "ほか %d 件は画面で確認してください。\n", total-len(items))
	}
	return nil
}

// printScan はスキャンの状態、ツールごとの結果、優先度ごとの件数を表示する。
func printScan(out io.Writer, s Scan) {
	fmt.Fprintf(out, "スキャン #%d（プロジェクト %d）: %s\n", s.ID, s.ProjectID, label(s.Status))
	if s.Error != "" {
		fmt.Fprintf(out, "  %s\n", s.Error)
	}
	if s.Scope != nil {
		fmt.Fprintf(out, "  条件: 対象 %s ・ 除外 %s ・ ツール %s\n", patterns(s.Scope.Include, "すべて"), patterns(s.Scope.Exclude, "なし"), toolNames(s.Scope.Tools))
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, t := range s.Tasks {
		detail := t.Error
		if t.Status == statusSucceeded {
			detail = fmt.Sprintf("%d 件", t.FindingCount)
		}
		if t.Attempt > 1 {
			detail += fmt.Sprintf("（%d回目）", t.Attempt)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", t.Tool, label(t.Status), detail)
	}
	_ = tw.Flush()
	if !s.Active() {
		fmt.Fprintf(out, "検出: P0 %d / P1 %d / P2 %d / P3 %d（合計 %d）\n", s.Counts.P0, s.Counts.P1, s.Counts.P2, s.Counts.P3, s.Counts.Total)
	}
}

// scopePatternsShown は、条件の表示に並べるパターンの数。残りは個数だけを出す。
const scopePatternsShown = 3

// patterns は条件のパターンを1行に並べる。
func patterns(ps []string, none string) string {
	if len(ps) == 0 {
		return none
	}
	if len(ps) <= scopePatternsShown {
		return strings.Join(ps, "、")
	}
	return strings.Join(ps[:scopePatternsShown], "、") + fmt.Sprintf("（ほか %d 個）", len(ps)-scopePatternsShown)
}

var toolLabel = map[string]string{"sast": "SAST", "sca": "SCA", "iac": "IaC", "secrets": "Secrets"}

// toolNames は条件のツールの種別を、画面と同じ名前で並べる。
func toolNames(ts []string) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		if l, ok := toolLabel[t]; ok {
			t = l
		}
		out[i] = t
	}
	return strings.Join(out, "、")
}

// wait はスキャンが終わるまで待ち、終わった状態を返す。ctx が終わったら（Ctrl+C など）待つのをやめる。スキャンは止めない。
func wait(ctx context.Context, c *Client, out io.Writer, s Scan, poll time.Duration) (Scan, error) {
	last := ""
	for s.Active() {
		if s.Status != last {
			fmt.Fprintf(out, "スキャン #%d: %s…\n", s.ID, label(s.Status))
			last = s.Status
		}
		select {
		case <-ctx.Done():
			return s, stoppedWaiting(s.ID)
		case <-time.After(poll):
		}
		next, err := c.Scan(ctx, s.ID)
		if err != nil {
			// 状態を確かめている最中に中断（Ctrl+C）されたときも、要求の失敗ではなく、待つのをやめたことを伝える（Issue #67）。
			if ctx.Err() != nil {
				return s, stoppedWaiting(s.ID)
			}
			return s, err
		}
		s = next
	}
	return s, nil
}

// stoppedWaiting は、待つのを中断したときのエラー。スキャンはサーバーで続いている。
func stoppedWaiting(scanID int64) error {
	return fmt.Errorf("待つのをやめました。スキャンはサーバーで続いています。`vulnora status -scan %d` で確認できます", scanID)
}

// finish は、受け付けたスキャンを表示する。doWait なら終わるまで待ち、結果に応じた終了コードを返す。
func finish(ctx context.Context, c *Client, out io.Writer, s Scan, doWait bool, poll time.Duration) (int, error) {
	if !doWait {
		fmt.Fprintf(out, "スキャン #%d を受け付けました。`vulnora status -scan %d` で確認できます。\n", s.ID, s.ID)
		return ExitOK, nil
	}
	s, err := wait(ctx, c, out, s, poll)
	if err != nil {
		return ExitError, err
	}
	printScan(out, s)
	return exitCode(s), nil
}

// StartScan はプロジェクトのスキャンを始める。doWait なら終わるまで待つ。
// アップロードが2つ以上あれば、まとめてスキャンすることを知らせる（Issue #247。止めない）。
func StartScan(ctx context.Context, c *Client, out io.Writer, projectID int64, doWait bool, poll time.Duration) (int, error) {
	// 数を取れなくてもスキャンは始める（知らせるためだけに取るので）。
	if n, err := c.UploadCount(ctx, projectID); err == nil && n >= 2 {
		fmt.Fprintf(out, "注意: アップロードが %d 件あり、まとめてスキャンします。古い版が残っていると、古い版の検出も混ざります。置き換えるには -keep-old を付けずに取り込み直してください。\n", n)
	}
	s, err := c.StartScan(ctx, projectID)
	if err != nil {
		return ExitError, err
	}
	return finish(ctx, c, out, s, doWait, poll)
}

// Recheck は、コードを読み直さず、SBOM と脆弱性 DB の照合だけをやり直す（Issue #76）。doWait なら終わるまで待つ。
// update-db のあとに呼ぶと、新しく公開された脆弱性を、全体のスキャンをせずに見つけられる。
func Recheck(ctx context.Context, c *Client, out io.Writer, projectID int64, doWait bool, poll time.Duration) (int, error) {
	s, err := c.Recheck(ctx, projectID)
	if err != nil {
		return ExitError, err
	}
	return finish(ctx, c, out, s, doWait, poll)
}

// RetryScan は、スキャンの失敗したツールだけをやり直す（Issue #54）。doWait なら終わるまで待つ。
func RetryScan(ctx context.Context, c *Client, out io.Writer, scanID int64, doWait bool, poll time.Duration) (int, error) {
	s, err := c.Retry(ctx, scanID)
	if err != nil {
		return ExitError, err
	}
	return finish(ctx, c, out, s, doWait, poll)
}

// printPackSummary は、集めた内容（送るファイル数とサイズ、除いたものの内訳）を表示する（Issue #175）。
func printPackSummary(out io.Writer, p *Pack, opt PackOptions) {
	switch {
	case p.UsedGit:
		fmt.Fprintln(out, ".gitignore に従って、送るファイルを選びました。")
	case opt.IncludeIgnored:
		fmt.Fprintln(out, "-include-ignored のため、.gitignore と決まった除外の一覧を使わずに選びました（.git は除きます）。")
	default:
		fmt.Fprintln(out, p.Note+"。")
	}
	fmt.Fprintf(out, "送るファイル: %d 件（%s）\n", p.Files, FormatBytes(p.Bytes))
	var skipped []string
	if p.Ignored > 0 {
		skipped = append(skipped, fmt.Sprintf(".gitignore %d（ディレクトリはまとめて1件）", p.Ignored))
	}
	if p.DefaultDirs > 0 {
		skipped = append(skipped, fmt.Sprintf("決まった一覧のディレクトリ %d", p.DefaultDirs))
	}
	if p.Excluded > 0 {
		skipped = append(skipped, fmt.Sprintf("-exclude %d", p.Excluded))
	}
	if p.Symlinks > 0 {
		skipped = append(skipped, fmt.Sprintf("シンボリックリンク %d", p.Symlinks))
	}
	if p.Other > 0 {
		skipped = append(skipped, fmt.Sprintf("その他（特殊なファイル、使えない名前、読めないもの） %d", p.Other))
	}
	if len(skipped) > 0 {
		fmt.Fprintf(out, "除いたもの: %s\n", strings.Join(skipped, "、"))
	}
}

// DryRunDir は、フォルダから送る予定の内容を、最上位の要素ごとに表示する。サーバーには接続しない（Issue #175）。
func DryRunDir(ctx context.Context, out io.Writer, dir string, opt PackOptions) error {
	p, err := CollectDir(ctx, dir, opt)
	if err != nil {
		return err
	}
	printPackSummary(out, p, opt)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  場所\tファイル\tサイズ")
	for _, d := range p.Top {
		name := d.Name
		if name == "." {
			name = "（フォルダ直下）"
		}
		fmt.Fprintf(tw, "  %s\t%d\t%s\n", name, d.Files, FormatBytes(d.Bytes))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(out, "-dry-run のため、送っていません（送る名前: %s）。\n", p.Name)
	return nil
}

// UploadDir は、フォルダを tar.gz に固めてプロジェクトに取り込む（Issue #175）。replace なら古い版を置き換える。
// 上限は送る前にも確かめる（サーバーでも確かめる）。フォルダのフルパスはサーバーへ送らず、名前にはフォルダ名だけを使う。
func UploadDir(ctx context.Context, c *Client, out io.Writer, projectID int64, dir string, opt PackOptions, replace bool) (Upload, error) {
	p, err := CollectDir(ctx, dir, opt)
	if err != nil {
		return Upload{}, err
	}
	printPackSummary(out, p, opt)
	u, err := c.Upload(ctx, projectID, p.Name, replace, func(w io.Writer) error { return p.WriteTarGz(ctx, w) })
	if err != nil {
		return Upload{}, err
	}
	fmt.Fprintf(out, "取り込みました: アップロード #%d（%d 件、%s）", u.ID, u.FileCount, FormatBytes(p.Bytes))
	if replace {
		fmt.Fprint(out, "。古い版は削除しました")
	}
	fmt.Fprintln(out, "。")
	if u.SkippedCount > 0 {
		fmt.Fprintf(out, "サーバーで飛ばしたもの: %d 件\n", u.SkippedCount)
	}
	return u, nil
}

// ScanDir は、フォルダを取り込んでからスキャンを始める（Issue #175）。doWait なら終わるまで待つ。
func ScanDir(ctx context.Context, c *Client, out io.Writer, projectID int64, dir string, opt PackOptions, replace, doWait bool, poll time.Duration) (int, error) {
	if _, err := UploadDir(ctx, c, out, projectID, dir, opt, replace); err != nil {
		return ExitError, err
	}
	return StartScan(ctx, c, out, projectID, doWait, poll)
}

// Status はスキャンの状態を表示する。終了コードはスキャンの結果によらず ExitOK（結果で分けたいときは scan -wait を使う）。
func Status(ctx context.Context, c *Client, out io.Writer, scanID int64) error {
	s, err := c.Scan(ctx, scanID)
	if err != nil {
		return err
	}
	printScan(out, s)
	return nil
}

// SaveReport はスキャンのレポートを path に保存する。format は md か pdf。
// 同じディレクトリの一時ファイルに書いてから置き換えるので、失敗しても途中までのファイルは残らない。
func SaveReport(ctx context.Context, c *Client, out io.Writer, scanID int64, format, path string) error {
	if format != "md" && format != "pdf" {
		return errors.New("-format は md か pdf にしてください")
	}
	if path == "" {
		return errors.New("-o で保存先のファイルを指定してください")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(abs), ".vulnora-report-*")
	if err != nil {
		return fmt.Errorf("保存先に書けません: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	n, err := c.Report(ctx, scanID, format, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, filePerm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, abs); err != nil {
		return err
	}
	fmt.Fprintf(out, "レポートを保存しました: %s（%d バイト）\n", abs, n)
	return nil
}
