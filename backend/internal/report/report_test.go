package report

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func TestEsc(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"そのまま", "SQL インジェクション", "SQL インジェクション"},
		{"画像（外部への通信）", "![x](https://evil.example/a.png)", `\!\[x\](https\://evil.example/a.png)`},
		{"HTML", "<img src=x onerror=alert(1)>", `\<img src\=x onerror\=alert(1)\>`},
		{"Marp のディレクティブ", "<!-- _class: lead -->", `\<\!-- \_class\: lead --\>`},
		{"表の区切り", "a|b", `a\|b`},
		{"数式", "$x^2$", `\$x^2\$`},
		{"絵文字の短縮記法", ":smile:", `\:smile\:`},
		{"エンティティ", "&lt;", `\&lt;`},
		{"強調とコード", "*a* _b_ `c` ~~d~~", "\\*a\\* \\_b\\_ \\`c\\` \\~\\~d\\~\\~"},
		{"改行で構造を変えない", "a\n---\n# h", `a --- \# h`},
		{"バックスラッシュ", `a\*`, `a\\\*`},
		{"制御文字", "a\x00b c", "a b c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := esc(tt.in); got != tt.want {
				t.Fatalf("esc(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func line(n int) *int { return &n }

func sample(n int) Input {
	finished := time.Date(2026, 11, 11, 10, 30, 0, 0, time.Local)
	in := Input{
		Project: store.Project{ID: 1, Name: "顧客A <script>alert(1)</script>"},
		Run: store.ScanRun{ID: 7, Status: store.StatusPartial, FinishedAt: &finished,
			Counts: store.Counts{P0: 1, P1: n, Total: n + 1},
			Tasks: []store.ScanTask{
				{Tool: "semgrep", Category: "sast", Status: store.StatusSucceeded, Image: "docker.io/semgrep/semgrep:1.179.0@sha256:abc", FindingCount: n},
				{Tool: "gitleaks", Category: "secrets", Status: store.StatusSucceeded, Image: "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:def", FindingCount: 1},
				{Tool: "trivy", Category: "sca", Status: store.StatusFailed, Image: "docker.io/aquasec/trivy:0.75.0@sha256:ghi"},
			}},
		PrevRunID: 6, NewCount: 1, MissingCount: 2,
		GeneratedAt: time.Date(2026, 11, 11, 12, 0, 0, 0, time.Local),
	}
	in.Findings = append(in.Findings, store.Finding{
		Category: "secrets", Tool: "gitleaks", RuleID: "aws-access-token", Title: "AWS Access Token",
		// Message やコードはレポートに出さない
		Message: "AKIAXXXXXXXXXXXXXXXX が見つかりました", FilePath: "config/.env", StartLine: line(3),
		EffectivePriority: 0, IsNew: true,
		Track: &store.Track{Status: store.TrackOpen, DueOn: "2026-11-01", Note: "社内メモ: 担当は山田"},
	})
	for i := 0; i < n; i++ {
		in.Findings = append(in.Findings, store.Finding{
			Category: "sast", Tool: "semgrep", Title: "![x](https://evil.example/p.png) 危険な関数", Message: "code: eval(input)",
			FilePath: "src/app.py", StartLine: line(i + 1), EffectivePriority: 1,
		})
	}
	in.Findings = append(in.Findings, store.Finding{
		Category: "iac", Tool: "checkov", Title: "S3 を公開している", EffectivePriority: 2, FilePath: "main.tf",
		Track: &store.Track{Status: store.TrackAccepted, StatusReason: "検証環境のみ | 期限内に削除", ExceptionExpiresOn: "2026-12-31"},
	})
	return in
}

func TestRender(t *testing.T) {
	out := string(Render(sample(3)))

	if !strings.HasPrefix(out, "---\nmarp: true\n") {
		t.Fatalf("front-matter で始まらない: %.40q", out)
	}
	mustContain := []string{
		"# セキュリティ診断レポート",
		`## 顧客A \<script\>alert(1)\</script\>`, // プロジェクト名もエスケープする
		"スキャン #7",
		"新規 1 件",
		"注意: 失敗したツールがあります（trivy）",
		"# 優先して対応するもの",
		"*新規* AWS Access Token",
		"**2026-11-01 超過**",
		`検証環境のみ \| 期限内に削除`,
		"| semgrep | SAST | 1.179.0 | 成功 | 3 |",
		"| gitleaks | Secrets | v8.30.1 | 成功 | 1 |",
		"# 前回から新しく出た検出（#6 と比較）",
	}
	for _, s := range mustContain {
		if !strings.Contains(out, s) {
			t.Errorf("含まれていない: %q", s)
		}
	}
	// コード、シークレット、ツールのメッセージ、利用者のメモは出さない。ツールの文字列が画像や HTML にならない
	mustNotContain := []string{"AKIA", "eval(input)", "社内メモ", "山田", "](https://evil", "<script>", "<img"}
	// 絵文字は Marp で外部の画像に置き換えられるため使わない
	if regexp.MustCompile(`[\x{1F300}-\x{1FAFF}\x{2600}-\x{27BF}]`).MatchString(out) {
		t.Error("絵文字が含まれている")
	}
	for _, s := range mustNotContain {
		if strings.Contains(out, s) {
			t.Errorf("含まれてはいけない: %q", s)
		}
	}
	// 画像の構文（エスケープされていない ![）が無い
	if regexp.MustCompile(`(^|[^\\])!\[`).MatchString(out) {
		t.Error("エスケープされていない画像の構文がある")
	}
	// HTML コメントは自分で書いた Marp のディレクティブと説明だけ
	for _, m := range regexp.MustCompile(`<!--[^\n]*-->`).FindAllString(out, -1) {
		if !strings.HasPrefix(m, "<!-- _") && !strings.HasPrefix(m, "<!-- このファイルは") {
			t.Errorf("想定外の HTML コメント: %q", m)
		}
	}
}

// 付録に、EPSS・KEV による加点の規則と、スキャンの時点のデータを書く（Issue #52）。
func TestRenderBoostNote(t *testing.T) {
	thr := 0.25
	tests := []struct {
		name    string
		edit    func(in *Input)
		want    []string
		wantNot []string
	}{
		{"データなし", func(*Input) {}, []string{"データを取得していなかったため行っていません"}, []string{"1段階上げています", "*KEV*", "出典"}},
		{"EPSS と KEV", func(in *Input) {
			in.Run.EPSSDate, in.Run.KEVVersion, in.Run.EPSSThreshold = "2026-11-11", "2026.11.10", &thr
			in.Findings[1].KEV = true
		}, []string{"KEV（悪用が確認された脆弱性）に載っている CVE は P0", "が 0.25 以上の CVE は1段階上げています", "EPSS は 2026-11-11 時点", "KEV は版 2026.11.10", "*KEV* ", "出典: " + attributionKEV + "、" + attributionEPSS}, nil},
		{"KEV だけ", func(in *Input) { in.Run.KEVVersion = "2026.11.10" },
			[]string{"KEV（悪用が確認された脆弱性）に載っている CVE は P0", "KEV は版 2026.11.10", "出典: " + attributionKEV}, []string{"1段階上げています", "EPSS は", attributionEPSS}},
		// 版や日付はファイルから読んだ文字列なので、Markdown として解釈させない。
		{"版の文字列をエスケープする", func(in *Input) { in.Run.KEVVersion = "![x](https://evil.example/a.png)" }, []string{`\!\[x\]`}, []string{"![x](https://evil"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := sample(2)
			tt.edit(&in)
			out := string(Render(in))
			for _, s := range tt.want {
				if !strings.Contains(out, s) {
					t.Errorf("含まれていない: %q", s)
				}
			}
			for _, s := range tt.wantNot {
				if strings.Contains(out, s) {
					t.Errorf("含まれてはいけない: %q", s)
				}
			}
		})
	}
}

// 一覧は1枚 rowsPerSlide 件、最大 maxListSlides 枚。超えた分は件数だけを書く（P1 が 37 件と P0 が1件で 38 件）。
func TestRenderLimitsRows(t *testing.T) {
	n := rowsPerSlide*maxListSlides + 5
	out := string(Render(sample(n)))
	if c := strings.Count(out, "# 優先して対応するもの"); c != maxListSlides {
		t.Fatalf("スライドの枚数 = %d, want %d", c, maxListSlides)
	}
	if !strings.Contains(out, "ほか 6 件は vulnora の画面で確認してください（全 38 件）") {
		t.Fatalf("残りの件数が無い:\n%s", out)
	}
}

// 前回のスキャンが無いときは差分のスライドを作らない。
func TestRenderWithoutPrevious(t *testing.T) {
	in := sample(1)
	in.PrevRunID, in.NewCount, in.MissingCount = 0, 0, 0
	for i := range in.Findings {
		in.Findings[i].IsNew = false
	}
	out := string(Render(in))
	if strings.Contains(out, "前回から新しく出た") || strings.Contains(out, "*新規*") {
		t.Fatal("前回が無いのに差分がある")
	}
	if !strings.Contains(out, "比べられる前回のスキャンはありません") {
		t.Fatal("初回の説明が無い")
	}
}

func TestImageVersion(t *testing.T) {
	tests := map[string]string{
		"docker.io/semgrep/semgrep:1.179.0@sha256:abc": "1.179.0",
		"localhost:5000/tool@sha256:abc":               "—",
		"tool":                                         "—",
	}
	for in, want := range tests {
		if got := imageVersion(in); got != want {
			t.Errorf("imageVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDumpSample は VULNORA_DUMP_REPORT にパスを渡したときだけ、見た目の確認用にサンプルのレポートを書き出す。
//
//	VULNORA_DUMP_REPORT=/tmp/sample.md go test ./internal/report/ -run TestDumpSample
func TestDumpSample(t *testing.T) {
	path := os.Getenv("VULNORA_DUMP_REPORT")
	if path == "" {
		t.Skip("VULNORA_DUMP_REPORT が未設定")
	}
	if err := os.WriteFile(path, Render(sample(12)), 0o600); err != nil { //nolint:gosec // G703: 検証用に開発者が環境変数で指定する出力先
		t.Fatal(err)
	}
}

// Issue #248: 条件で絞ったスキャンは、サマリーで知らせ、付録に条件を書く。比べなかった前回の検出の件数も書く。
func TestRenderScope(t *testing.T) {
	many := make([]string, 12)
	for i := range many {
		many[i] = "d" + strconv.Itoa(i) + "/"
	}
	tests := []struct {
		name        string
		scope       string
		outOfScope  int
		mustHave    []string
		mustNotHave []string
	}{
		{"条件なし", "", 0,
			[]string{"SAST ・ SCA ・ IaC ・ Secrets", "対象: アップロードしたすべてのファイルを、4つのツールで調べました"},
			[]string{"スキャンの条件で、対象", "比べていません", "# 付録: スキャンの対象"}},
		{"パスとツールを絞った", `{"include":["src/**","a|b/<img src=x>"],"exclude":["**/testdata/"],"tools":["sast","secrets"]}`, 4,
			[]string{
				"\nSAST ・ Secrets\n",
				"注意: スキャンの条件で、対象のファイルかツールを絞っています",
				"前回の検出のうち 4 件は、今回のスキャンの条件の外にあるため比べていません",
				"動かしたツールは SAST、Secrets。条件は次のスライドに書いています",
				"# 付録: スキャンの対象",
				"- 動かしたツール: SAST、Secrets",
				`対象にしたパス: src/\*\*、a\|b/\<img src\=x\>`,
				`除いたパス: \*\*/testdata/`,
			},
			[]string{"<img src=x>"}},
		{"パターンが多くても省かない", `{"include":[],"exclude":["` + strings.Join(many, `","`) + `"],"tools":["sast","sca","iac","secrets"]}`, 0,
			// 省かない
			[]string{"d9/、d10/、d11/", "対象にしたパス: すべて"},
			[]string{"ほか"}},
		{"記録が読めない", `{"include":["/abs"],"tools":["sast"]}`, 0,
			[]string{"条件の記録を読めませんでした", "注意: スキャンの条件で"},
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := sample(1)
			if tt.scope != "" {
				in.Run.Scope = []byte(tt.scope)
			}
			in.OutOfScope = tt.outOfScope
			out := string(Render(in))
			for _, s := range tt.mustHave {
				if !strings.Contains(out, s) {
					t.Errorf("含まれていない: %q", s)
				}
			}
			for _, s := range tt.mustNotHave {
				if strings.Contains(out, s) {
					t.Errorf("含まれてはいけない: %q", s)
				}
			}
		})
	}
}
