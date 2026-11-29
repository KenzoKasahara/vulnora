// Package report はスキャン結果を Markdown のレポートにする（Issue #29）。
//
// 出力は Marp（https://marp.app/）の書式に沿った Markdown 1ファイルで、Marp で開くとスライドになり、
// そのままでも普通の Markdown として読める。テーマの CSS は front-matter に埋め込み、外部のフォントや画像は読み込まない。
//
// 含めないもの: コードの断片、シークレットの値、AI の出力、利用者のメモ（要件定義書 v3「ログのマスキング」、7.8.7）。
// ツールが出した文字列は信用しない。Markdown と HTML として解釈されないようにエスケープし、
// 悪意のあるリポジトリが仕込んだ画像やリンク、Marp のディレクティブ、数式などが働かないようにする。
package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 1枚のスライドに載せる表の行数と、一覧に載せるスライドの枚数の上限。超えた分は画面で見てもらう。
const (
	rowsPerSlide   = 8
	maxListSlides  = 4
	dueSoonDays    = 14
	maxTitleRunes  = 70
	maxPathRunes   = 48
	maxReasonRunes = 60
)

// Input はレポートの材料。
type Input struct {
	Project store.Project
	Run     store.ScanRun
	// PrevRunID は比べた前回のスキャン。無ければ 0。
	PrevRunID    int64
	NewCount     int
	MissingCount int
	// OutOfScope は、前回の検出のうち今回の条件の外にあって比べなかったものの件数（Issue #248）。
	OutOfScope int
	// Findings は今回のスキャンの検出結果（上書き後の優先度順）。IsNew と Track を埋めておく。
	Findings []store.Finding
	// Truncated は Findings が全件でないとき true。
	Truncated   bool
	GeneratedAt time.Time
}

var categoryLabel = map[string]string{"sast": "SAST", "sca": "SCA", "iac": "IaC", "secrets": "Secrets"}

var categoryOrder = []string{"sast", "sca", "iac", "secrets"}

var trackLabel = map[string]string{
	store.TrackOpen:          "未対応",
	store.TrackInProgress:    "対応中",
	store.TrackFixed:         "修正済み",
	store.TrackAccepted:      "例外",
	store.TrackFalsePositive: "誤検出",
}

var trackOrder = []string{store.TrackOpen, store.TrackInProgress, store.TrackFixed, store.TrackAccepted, store.TrackFalsePositive}

var runStatusLabel = map[string]string{
	store.StatusSucceeded: "成功",
	store.StatusPartial:   "一部失敗",
	store.StatusFailed:    "失敗",
	store.StatusQueued:    "待機中",
	store.StatusRunning:   "実行中",
}

// prioMark は表の中の優先度。P0 と P1 は強調にして、テーマの CSS で色と印を付ける。
// 絵文字は使わない（Marp は絵文字を外部の画像に置き換えるため、開いたときに外部へ通信してしまう）。
var prioMark = map[int]string{0: "**P0**", 1: "*P1*", 2: "P2", 3: "P3"}

// Render はレポートの Markdown を返す。
func Render(in Input) []byte {
	r := renderer{in: in, today: in.GeneratedAt.Local().Format(store.DateLayout)}
	r.frontMatter()
	r.cover()
	r.summary()
	r.breakdown()
	r.actionList()
	r.changes()
	r.deadlines()
	r.exceptions()
	r.appendix()
	r.scopeSlide()
	return []byte(r.b.String())
}

type renderer struct {
	in    Input
	today string
	b     strings.Builder
}

func (r *renderer) line(s ...string) {
	for _, x := range s {
		r.b.WriteString(x)
	}
	r.b.WriteByte('\n')
}

// slide は新しいスライドを始める。class は Marp のスライドごとのクラス（固定の値だけを渡す）。
func (r *renderer) slide(class string) {
	r.line()
	r.line("---")
	r.line()
	if class != "" {
		r.line("<!-- _class: ", class, " -->")
		r.line()
	}
}

func (r *renderer) frontMatter() {
	r.line("---")
	r.line("marp: true")
	r.line("theme: default")
	r.line("size: 16:9")
	r.line("paginate: true")
	// header と footer には利用者やツールの文字列を入れない（YAML と Markdown の両方で解釈されるため）。
	r.line("header: 'vulnora セキュリティ診断レポート'")
	r.line("footer: 'スキャン #", strconv.FormatInt(r.in.Run.ID, 10), " ・ 出力 ", r.in.GeneratedAt.Local().Format("2006-01-02"), "'")
	r.line("style: |")
	for _, l := range strings.Split(strings.TrimSpace(theme), "\n") {
		r.line("  ", l)
	}
	r.line("---")
	r.line()
	r.line("<!-- このファイルは vulnora が出力した Marp 形式の Markdown です。VS Code の Marp 拡張や Marp CLI でスライドとして表示、PDF に変換できます。 -->")
}

func (r *renderer) cover() {
	r.line()
	r.line("<!-- _class: lead -->")
	r.line("<!-- _paginate: false -->")
	r.line("<!-- _header: '' -->")
	r.line("<!-- _footer: '' -->")
	r.line()
	r.line("# セキュリティ診断レポート")
	r.line()
	r.line("## ", esc(r.in.Project.Name))
	r.line()
	run := r.in.Run
	r.line("スキャン #", strconv.FormatInt(run.ID, 10), " ・ 実施 ", fmtTime(run.FinishedAt), " ・ ", runStatusLabel[run.Status])
	r.line()
	r.line(strings.Join(r.toolLabels(), " ・ "))
	// SBOM の再照合（Issue #76）は、SCA だけを新しい脆弱性 DB で調べ直したもの。読み手に分かるように書く。
	if run.Kind == store.KindRecheck && run.BaseRunID != nil {
		r.line()
		r.line("スキャン #", strconv.FormatInt(*run.BaseRunID, 10), " の依存ライブラリの一覧（SBOM）を、新しい脆弱性 DB と照合し直した結果です。SAST、IaC、Secrets は、スキャン #", strconv.FormatInt(*run.BaseRunID, 10), " の結果です。")
	}
}

func (r *renderer) summary() {
	c := r.in.Run.Counts
	r.slide("kpi")
	r.line("# サマリー")
	r.line()
	r.line("| P0 | P1 | P2 | P3 | 合計 |")
	r.line("|:-:|:-:|:-:|:-:|:-:|")
	r.line("| ", itoa(c.P0), " | ", itoa(c.P1), " | ", itoa(c.P2), " | ", itoa(c.P3), " | ", itoa(c.Total), " |")
	r.line()
	if r.in.PrevRunID != 0 {
		r.line("- 前回のスキャン（#", strconv.FormatInt(r.in.PrevRunID, 10), "）から: **新規 ", itoa(r.in.NewCount), " 件** ・ 今回は検出されなかったもの ", itoa(r.in.MissingCount), " 件")
		if r.in.OutOfScope > 0 {
			r.line("- 前回の検出のうち ", itoa(r.in.OutOfScope), " 件は、今回のスキャンの条件の外にあるため比べていません（解消したとは限りません）")
		}
	} else {
		r.line("- 比べられる前回のスキャンはありません（初回）")
	}
	open, done := 0, 0
	for _, f := range r.in.Findings {
		switch statusOf(f) {
		case store.TrackOpen, store.TrackInProgress:
			open++
		default:
			done++
		}
	}
	r.line("- 対応が必要（未対応・対応中）: **", itoa(open), " 件** ・ 対応済み（修正済み・例外・誤検出）: ", itoa(done), " 件")
	if _, ok := r.scope(); ok {
		r.line("- 注意: スキャンの条件で、対象のファイルかツールを絞っています。条件は付録に書いています")
	}
	if failed := r.failedTools(); len(failed) > 0 {
		r.line("- 注意: 失敗したツールがあります（", strings.Join(failed, "、"), "）。そのツールの検出は含まれていません")
	}
	if r.in.Truncated {
		r.line("- 注意: 検出が多いため、集計の一部は先頭の検出だけで数えています。全件は画面で確認してください")
	}
}

// scope はスキャンで使った条件を返す。条件で絞っていないときは false。
// 記録が読めないときは、絞っていないと誤って伝えないよう、空の条件と true を返す。
func (r *renderer) scope() (*scanscope.Scope, bool) {
	if len(r.in.Run.Scope) == 0 {
		return nil, false
	}
	sc, err := scanscope.Decode(string(r.in.Run.Scope))
	if err != nil {
		return nil, true
	}
	return &sc, true
}

// toolLabels は、このスキャンで動かしたツールの種別を並べる。
func (r *renderer) toolLabels() []string {
	sc, ok := r.scope()
	var out []string
	for _, cat := range categoryOrder {
		if !ok || sc == nil || sc.HasTool(cat) {
			out = append(out, categoryLabel[cat])
		}
	}
	return out
}

func (r *renderer) failedTools() []string {
	var out []string
	for _, t := range r.in.Run.Tasks {
		if t.Status == store.StatusFailed {
			out = append(out, esc(t.Tool))
		}
	}
	return out
}

func (r *renderer) breakdown() {
	byCat := map[string]*[5]int{}
	byStatus := map[string]int{}
	for _, f := range r.in.Findings {
		c := byCat[f.Category]
		if c == nil {
			c = &[5]int{}
			byCat[f.Category] = c
		}
		if p := f.EffectivePriority; store.ValidPriority(p) {
			c[p-store.PriorityMin]++
		}
		c[4]++
		byStatus[statusOf(f)]++
	}
	r.slide("split")
	r.line("# 種別と対応状況")
	r.line()
	r.line("| 種別 | P0 | P1 | P2 | P3 | 計 |")
	r.line("|:--|--:|--:|--:|--:|--:|")
	for _, cat := range categoryOrder {
		c := byCat[cat]
		if c == nil {
			c = &[5]int{}
		}
		r.line("| ", categoryLabel[cat], " | ", itoa(c[0]), " | ", itoa(c[1]), " | ", itoa(c[2]), " | ", itoa(c[3]), " | ", itoa(c[4]), " |")
	}
	r.line()
	r.line("| 対応状況 | 件数 |")
	r.line("|:--|--:|")
	for _, st := range trackOrder {
		r.line("| ", trackLabel[st], " | ", itoa(byStatus[st]), " |")
	}
}

// actionList は優先して対応するもの（P0・P1 で未対応・対応中）を並べる。
func (r *renderer) actionList() {
	var rows []store.Finding
	for _, f := range r.in.Findings {
		if st := statusOf(f); f.EffectivePriority <= 1 && (st == store.TrackOpen || st == store.TrackInProgress) {
			rows = append(rows, f)
		}
	}
	r.findingSlides("優先して対応するもの（P0・P1）", rows,
		"P0・P1 で対応が必要な検出はありません。", findingHeader, r.findingRow)
}

func (r *renderer) changes() {
	if r.in.PrevRunID == 0 {
		return
	}
	var rows []store.Finding
	for _, f := range r.in.Findings {
		if f.IsNew {
			rows = append(rows, f)
		}
	}
	r.findingSlides("前回から新しく出た検出（#"+strconv.FormatInt(r.in.PrevRunID, 10)+" と比較）", rows,
		"前回のスキャンから新しく出た検出はありません。", findingHeader, r.findingRow)
}

// deadlines は対応期限を過ぎたもの、近いもの（14日以内）を並べる。対応済みは除く。
func (r *renderer) deadlines() {
	limit := r.in.GeneratedAt.Local().AddDate(0, 0, dueSoonDays).Format(store.DateLayout)
	var rows []store.Finding
	for _, f := range r.in.Findings {
		if f.Track == nil || f.Track.DueOn == "" || f.Track.DueOn > limit {
			continue
		}
		if st := statusOf(f); st == store.TrackOpen || st == store.TrackInProgress {
			rows = append(rows, f)
		}
	}
	if len(rows) == 0 {
		return
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Track.DueOn < rows[j].Track.DueOn })
	r.findingSlides("対応期限（過ぎたもの、"+itoa(dueSoonDays)+"日以内）", rows, "",
		"| 優先度 | 期限 | 状況 | 内容 | 場所 |\n|:--|:--|:--|:--|:--|", func(f store.Finding) string {
			due := f.Track.DueOn
			if due < r.today {
				due = "**" + due + " 超過**"
			}
			return "| " + prioMark[f.EffectivePriority] + " | " + due + " | " + trackLabel[statusOf(f)] + " | " + esc(trunc(f.Title, maxTitleRunes)) + " | " + location(f) + " |"
		})
}

func (r *renderer) exceptions() {
	var rows []store.Finding
	for _, f := range r.in.Findings {
		if st := statusOf(f); st == store.TrackAccepted || st == store.TrackFalsePositive {
			rows = append(rows, f)
		}
	}
	if len(rows) == 0 {
		return
	}
	r.findingSlides("例外と誤検出", rows, "",
		"| 優先度 | 判断 | 内容 | 理由 | 有効期限 |\n|:--|:--|:--|:--|:--|", func(f store.Finding) string {
			exp := "—"
			if f.Track.ExceptionExpiresOn != "" {
				exp = f.Track.ExceptionExpiresOn
			}
			return "| " + prioMark[f.EffectivePriority] + " | " + trackLabel[statusOf(f)] + " | " + esc(trunc(f.Title, maxTitleRunes)) +
				" | " + esc(trunc(f.Track.StatusReason, maxReasonRunes)) + " | " + exp + " |"
		})
}

func (r *renderer) appendix() {
	r.slide("appendix")
	r.line("# 付録: スキャンの条件")
	r.line()
	r.line("| ツール | 種別 | 版 | 結果 | 検出数 |")
	r.line("|:--|:--|:--|:--|--:|")
	for _, t := range r.in.Run.Tasks {
		r.line("| ", esc(t.Tool), " | ", categoryLabel[t.Category], " | ", esc(imageVersion(t.Image)), " | ", runStatusLabel[t.Status], " | ", itoa(t.FindingCount), " |")
	}
	r.line()
	r.scopeNote()
	r.line("- ツールはネットワークを切ったコンテナで、ソースを読み取り専用にして実行しました。対象のコードは実行していません")
	r.line("- 優先度: P0 は重大度 Critical と Secrets の検出、P1 は High、P2 は Medium、P3 は Low・Info。利用者が変えたものは変えた後の優先度です")
	r.line("- ", r.boostNote())
	r.line("- このレポートには、コードの断片、シークレットの値、AI の解析結果、対応メモを含めていません")
	r.line("- 一覧の表は1枚 ", itoa(rowsPerSlide), " 件、最大 ", itoa(rowsPerSlide*maxListSlides), " 件までです。全件は vulnora の画面で確認してください")
}

// scopeNote はスキャンで使った条件（Issue #248）を付録に書く。パターンは利用者が書いたものなのでエスケープする。
func (r *renderer) scopeNote() {
	sc, ok := r.scope()
	switch {
	case !ok:
		r.line("- 対象: アップロードしたすべてのファイルを、4つのツールで調べました")
		return
	case sc == nil:
		r.line("- 対象: スキャンの条件で絞りましたが、条件の記録を読めませんでした")
		return
	}
	r.line("- 対象: スキャンの条件で絞りました。動かしたツールは ", strings.Join(r.toolLabels(), "、"), "。条件は次のスライドに書いています")
}

// scopeSlide は、スキャンで使ったパスの条件を、別のスライドに省かずに書く（最大で 50 個ずつあり、付録に収まらないため）。
func (r *renderer) scopeSlide() {
	sc, ok := r.scope()
	if !ok || sc == nil {
		return
	}
	r.slide("appendix")
	r.line("# 付録: スキャンの対象")
	r.line()
	r.line("- 動かしたツール: ", strings.Join(r.toolLabels(), "、"))
	r.line("- 対象にしたパス: ", patternList(sc.Include, "すべて"))
	r.line("- 除いたパス: ", patternList(sc.Exclude, "なし"))
	r.line("- パスは、各アップロードの展開先（u1/ など）の中の、ルートからのパスです。対象が「すべて」なら全部のファイルを対象にし、除いたパスを優先しました")
}

// patternList はパターンを「、」でつなぐ。使った条件は監査の証跡になるので、省いたり切り詰めたりしない
// （個数と長さはサーバーの検証で、それぞれ 50 個、1つ 200 バイトまでに抑えてある）。
func patternList(ps []string, none string) string {
	if len(ps) == 0 {
		return none
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = esc(p)
	}
	return strings.Join(out, "、")
}

// boostNote は EPSS・KEV による加点の説明（Issue #52）。スキャンの時点のデータと閾値を書く。
func (r *renderer) boostNote() string {
	run := r.in.Run
	if run.EPSSDate == "" && run.KEVVersion == "" {
		return "EPSS・KEV による優先度の加点: このスキャンでは、データを取得していなかったため行っていません"
	}
	var parts, src, attribution []string
	if run.KEVVersion != "" {
		parts = append(parts, "KEV（悪用が確認された脆弱性）に載っている CVE は P0")
		src = append(src, "KEV は版 "+esc(run.KEVVersion))
		attribution = append(attribution, attributionKEV)
	}
	if run.EPSSDate != "" && run.EPSSThreshold != nil {
		parts = append(parts, "EPSS（30日以内に悪用される確率）が "+strconv.FormatFloat(*run.EPSSThreshold, 'f', -1, 64)+" 以上の CVE は1段階上げています")
		src = append(src, "EPSS は "+esc(run.EPSSDate)+" 時点")
		attribution = append(attribution, attributionEPSS)
	}
	return "EPSS・KEV による優先度の加点: " + strings.Join(parts, "、") + "（" + strings.Join(src, "、") + "）。KEV に載っている検出には「KEV」と書いています。出典: " + strings.Join(attribution, "、")
}

// 使ったデータの出典（Issue #132）。EPSS は利用の条件で出典の表示を求めている。レポートに外部の URL を入れないので、名前だけを書く。
const (
	attributionKEV  = "CISA の Known Exploited Vulnerabilities Catalog（KEV）"
	attributionEPSS = "FIRST の Exploit Prediction Scoring System（EPSS）"
)

const findingHeader = "| 優先度 | 種別 | 内容 | 場所 | 状況 |\n|:--|:--|:--|:--|:--|"

func (r *renderer) findingRow(f store.Finding) string {
	title := esc(trunc(f.Title, maxTitleRunes))
	if f.KEV {
		title = "*KEV* " + title
	}
	if f.IsNew {
		title = "*新規* " + title
	}
	st := trackLabel[statusOf(f)]
	if f.Track != nil && f.Track.DueOn != "" {
		st += "（期限 " + f.Track.DueOn + "）"
	}
	return "| " + prioMark[f.EffectivePriority] + " | " + categoryLabel[f.Category] + " | " + title + " | " + location(f) + " | " + st + " |"
}

// findingSlides は rows を1枚 rowsPerSlide 件ずつのスライドにする。rows が空なら empty だけのスライドを作る（empty も空なら作らない）。
func (r *renderer) findingSlides(title string, rows []store.Finding, empty, header string, row func(store.Finding) string) {
	if len(rows) == 0 {
		if empty == "" {
			return
		}
		r.slide("list")
		r.line("# ", title)
		r.line()
		r.line(empty)
		return
	}
	pages := (len(rows) + rowsPerSlide - 1) / rowsPerSlide
	if pages > maxListSlides {
		pages = maxListSlides
	}
	for p := 0; p < pages; p++ {
		r.slide("list")
		h := title
		if pages > 1 {
			h += fmt.Sprintf("（%d/%d）", p+1, pages)
		}
		r.line("# ", h)
		r.line()
		r.line(header)
		end := min((p+1)*rowsPerSlide, len(rows))
		for _, f := range rows[p*rowsPerSlide : end] {
			r.line(row(f))
		}
		if p == pages-1 {
			r.line()
			if rest := len(rows) - end; rest > 0 {
				r.line("ほか ", itoa(rest), " 件は vulnora の画面で確認してください（全 ", itoa(len(rows)), " 件）")
			} else {
				r.line("全 ", itoa(len(rows)), " 件")
			}
		}
	}
}

// statusOf は対応状況を返す。管理情報の無い（Issue #15 より前の）検出は未対応として扱う。
func statusOf(f store.Finding) string {
	if f.Track == nil || f.Track.Status == "" {
		return store.TrackOpen
	}
	return f.Track.Status
}

// location は検出の場所を返す（エスケープ済み）。SCA はパッケージと版、それ以外はファイルと行。
func location(f store.Finding) string {
	if f.Category == "sca" && f.PackageName != "" {
		s := esc(trunc(f.PackageName, 30)) + " " + esc(trunc(f.InstalledVersion, 20))
		if f.FixedVersion != "" {
			s += " → " + esc(trunc(f.FixedVersion, 20))
		}
		return s
	}
	if f.FilePath == "" {
		return "—"
	}
	p := truncHead(f.FilePath, maxPathRunes)
	if f.StartLine != nil {
		p += ":" + strconv.Itoa(*f.StartLine)
	}
	return esc(p)
}

// imageVersion はイメージ参照（repo:tag@sha256:...）からタグを返す。
func imageVersion(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 && !strings.Contains(ref[i:], "/") {
		return ref[i+1:]
	}
	return "—"
}

// markdownSpecial は esc がバックスラッシュでエスケープする文字。
// 強調、コード、リンクと画像、HTML とエンティティ、表の区切り、取り消し線、数式（$）、絵文字の短縮記法（:）を止める。
const markdownSpecial = "\\`*_[]<>!|$~:&#{}="

// esc は信用しない文字列を、Markdown のインライン（表のセルを含む）で文字どおりに表示されるようにする。
// 改行や制御文字は空白にし、行をまたいで構造を変えられないようにする。
func esc(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\n' || c == '\r' || c == '\t' || c < 0x20 || c == 0x7f || c == 0x2028 || c == 0x2029:
			b.WriteByte(' ')
		case strings.ContainsRune(markdownSpecial, c):
			b.WriteByte('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// trunc は先頭から n 文字に切り詰める。
func trunc(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	rs := []rune(s)
	return string(rs[:n-1]) + "…"
}

// truncHead は末尾の n 文字を残す（ファイルパスはファイル名の側が大事なため）。
func truncHead(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	rs := []rune(s)
	return "…" + string(rs[len(rs)-n+1:])
}

func itoa(n int) string {
	// 3桁ごとの区切り。
	s := strconv.Itoa(n)
	if n < 0 || len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04")
}
