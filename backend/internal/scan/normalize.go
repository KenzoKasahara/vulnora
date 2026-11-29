package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 正規化後の重大度。
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
	SevUnknown  = "unknown"
)

// Priority は優先度（0が最優先、P0〜P3）を決める。
//
// 要件定義書 v3 に算出規則の記載がないため、設計時に承認を得た規則を使う。表記は Issue #50 で P1〜P4 から P0〜P3 に変えた。
//   - P0: 重大度 Critical、または Secrets の検出（漏洩した認証情報は重大度によらず無効化を急ぐ）
//   - P1: High
//   - P2: Medium
//   - P3: Low、Info、Unknown
func Priority(category, severity string) int {
	if category == CategorySecrets || severity == SevCritical {
		return store.PriorityMin
	}
	switch severity {
	case SevHigh:
		return 1
	case SevMedium:
		return 2
	default:
		return store.PriorityMax
	}
}

// Parse はツールの出力を正規化した検出結果に変換する。ScanRunID と ProjectID は呼び出し側で設定する。
func Parse(tool string, data []byte) ([]store.Finding, error) {
	var (
		fs  []store.Finding
		err error
	)
	switch tool {
	case "semgrep":
		fs, err = parseSemgrep(data)
	case "trivy":
		fs, err = parseTrivy(data)
	case "gitleaks":
		fs, err = parseGitleaks(data)
	case "checkov":
		fs, err = parseCheckov(data)
	default:
		return nil, fmt.Errorf("unknown tool %q", tool)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s output: %w", tool, err)
	}
	for i := range fs {
		fs[i].Tool = tool
		fs[i].Priority = Priority(fs[i].Category, fs[i].Severity)
		fs[i].FilePath = relPath(fs[i].FilePath)
	}
	return fs, nil
}

// relPath はコンテナ内のパス（/src/u1/app.py）を、利用者に見せる相対パス（u1/app.py）にする。
func relPath(p string) string {
	if p == "" {
		return ""
	}
	p = path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/"))
	p = strings.TrimPrefix(p, mountSource+"/")
	return strings.TrimPrefix(p, "/")
}

func ptr(i int) *int {
	if i <= 0 {
		return nil
	}
	return &i
}

// --- Semgrep ---

type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Metadata struct {
				Title string `json:"title"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
}

func parseSemgrep(data []byte) ([]store.Finding, error) {
	var out semgrepOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	fs := make([]store.Finding, 0, len(out.Results))
	for _, r := range out.Results {
		title := r.Extra.Metadata.Title
		if title == "" {
			title = lastSegment(r.CheckID)
		}
		// extra.lines（該当行のコード）は取り込まない。コード断片を DB に持たない。
		fs = append(fs, store.Finding{
			Category:  CategorySAST,
			RuleID:    r.CheckID,
			Title:     title,
			Message:   r.Extra.Message,
			Severity:  semgrepSeverity(r.Extra.Severity),
			FilePath:  r.Path,
			StartLine: ptr(r.Start.Line),
			EndLine:   ptr(r.End.Line),
		})
	}
	return fs, nil
}

func semgrepSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return SevCritical
	case "ERROR", "HIGH":
		return SevHigh
	case "WARNING", "MEDIUM":
		return SevMedium
	case "INFO", "LOW":
		return SevLow
	default:
		return SevUnknown
	}
}

func lastSegment(id string) string {
	if i := strings.LastIndex(id, "."); i >= 0 && i < len(id)-1 {
		return id[i+1:]
	}
	return id
}

// --- Trivy ---

type trivyOutput struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func parseTrivy(data []byte) ([]store.Finding, error) {
	var out trivyOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	var fs []store.Finding
	for _, r := range out.Results {
		for _, v := range r.Vulnerabilities {
			title := v.Title
			if title == "" {
				title = v.VulnerabilityID
			}
			fs = append(fs, store.Finding{
				Category:         CategorySCA,
				RuleID:           v.VulnerabilityID,
				Title:            title,
				Message:          fmt.Sprintf("%s %s に既知の脆弱性 %s", v.PkgName, v.InstalledVersion, v.VulnerabilityID),
				Severity:         trivySeverity(v.Severity),
				FilePath:         r.Target,
				PackageName:      v.PkgName,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				CVEID:            v.VulnerabilityID,
				ReferenceURL:     safeURL(v.PrimaryURL),
			})
		}
	}
	return fs, nil
}

func trivySeverity(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return SevCritical
	case "HIGH":
		return SevHigh
	case "MEDIUM":
		return SevMedium
	case "LOW":
		return SevLow
	default:
		return SevUnknown
	}
}

// --- Gitleaks ---

// gitleaksFinding は取り込む項目だけを持つ。Secret、Match、Line は --redact 済みでも読み込まない。
type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
}

func parseGitleaks(data []byte) ([]store.Finding, error) {
	var out []gitleaksFinding
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	fs := make([]store.Finding, 0, len(out))
	for _, g := range out {
		title := g.Description
		if title == "" {
			title = g.RuleID
		}
		fs = append(fs, store.Finding{
			Category:  CategorySecrets,
			RuleID:    g.RuleID,
			Title:     title,
			Message:   "シークレットらしき値を検出（値はマスク済みで保存しない）",
			Severity:  SevHigh,
			FilePath:  g.File,
			StartLine: ptr(g.StartLine),
			EndLine:   ptr(g.EndLine),
		})
	}
	return fs, nil
}

// --- Checkov ---

type checkovReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []struct {
			CheckID       string `json:"check_id"`
			CheckName     string `json:"check_name"`
			FilePath      string `json:"file_path"`
			FileLineRange []int  `json:"file_line_range"`
			Resource      string `json:"resource"`
			Severity      string `json:"severity"`
			Guideline     string `json:"guideline"`
		} `json:"failed_checks"`
	} `json:"results"`
}

// parseCheckov は単一フレームワークのときのオブジェクトと、複数フレームワークのときの配列の両方を受け付ける。
func parseCheckov(data []byte) ([]store.Finding, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	var reports []checkovReport
	if data[0] == '[' {
		if err := json.Unmarshal(data, &reports); err != nil {
			return nil, err
		}
	} else {
		var r checkovReport
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		reports = []checkovReport{r}
	}
	var fs []store.Finding
	for _, r := range reports {
		for _, c := range r.Results.FailedChecks {
			sev := trivySeverity(c.Severity)
			if sev == SevUnknown {
				// OSS 版の Checkov は重大度を返さないことが多い。設計時の規則で Medium とする。
				sev = SevMedium
			}
			var start, end int
			if len(c.FileLineRange) == 2 {
				start, end = c.FileLineRange[0], c.FileLineRange[1]
			}
			msg := c.CheckName
			if c.Resource != "" {
				msg = fmt.Sprintf("%s（リソース: %s）", c.CheckName, c.Resource)
			}
			fs = append(fs, store.Finding{
				Category:     CategoryIaC,
				RuleID:       c.CheckID,
				Title:        c.CheckName,
				Message:      msg,
				Severity:     sev,
				FilePath:     c.FilePath,
				StartLine:    ptr(start),
				EndLine:      ptr(end),
				ReferenceURL: safeURL(c.Guideline),
			})
		}
	}
	return fs, nil
}

// safeURL は http(s) の URL だけを残す。javascript: などを画面のリンクにしない。
func safeURL(u string) string {
	l := strings.ToLower(u)
	if strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") {
		return u
	}
	return ""
}
