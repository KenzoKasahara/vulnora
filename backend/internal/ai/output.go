package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// outputSchema は AI の出力の JSON スキーマ。検証（parseOutput）と同じ形にする。
// プロンプトは DB で編集できるが、スキーマは検証と対になるためコードで固定する。
var outputSchema = json.RawMessage(`{
  "type": "object",
  "additionalProperties": false,
  "required": ["summary", "impact", "remediation", "falsePositive", "evidence"],
  "properties": {
    "summary": {"type": "string", "description": "検出内容の要約（日本語、1〜3文）"},
    "impact": {"type": "string", "description": "悪用されたときの影響（日本語）"},
    "remediation": {"type": "string", "description": "修正方針（日本語）"},
    "falsePositive": {
      "type": "object",
      "additionalProperties": false,
      "required": ["likelihood", "reason"],
      "properties": {
        "likelihood": {"type": "string", "enum": ["low", "medium", "high"]},
        "reason": {"type": "string"}
      }
    },
    "evidence": {
      "type": "array",
      "maxItems": 10,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["filePath", "line", "note"],
        "properties": {
          "filePath": {"type": "string"},
          "line": {"type": "integer"},
          "note": {"type": "string"}
        }
      }
    }
  }
}`)

const outputSchemaName = "finding_analysis"

// 各項目の文字数の上限。
const (
	maxSummaryRunes     = 1000
	maxImpactRunes      = 2000
	maxRemediationRunes = 4000
	maxReasonRunes      = 1000
	maxNoteRunes        = 500
	maxEvidence         = 10
)

type output struct {
	Summary       string `json:"summary"`
	Impact        string `json:"impact"`
	Remediation   string `json:"remediation"`
	FalsePositive *struct {
		Likelihood string `json:"likelihood"`
		Reason     string `json:"reason"`
	} `json:"falsePositive"`
	Evidence []struct {
		FilePath string `json:"filePath"`
		Line     int    `json:"line"`
		Note     string `json:"note"`
	} `json:"evidence"`
}

var errInvalidOutput = errors.New("AI の出力が決められた形式（JSON スキーマ）に合いません")

// parseOutput は AI の出力を固定のスキーマで検証する。
// 根拠は、AI に渡したコード片の中のファイルと行だけを実在するものとして残し、それ以外は捨てて数を返す。
func parseOutput(text string, snip *Snippet) (store.AnalysisResult, error) {
	text = stripCodeFence(text)
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	var o output
	if err := dec.Decode(&o); err != nil {
		return store.AnalysisResult{}, errInvalidOutput
	}
	if dec.More() {
		return store.AnalysisResult{}, errInvalidOutput
	}
	if o.FalsePositive == nil || o.Evidence == nil {
		return store.AnalysisResult{}, errInvalidOutput
	}
	switch o.FalsePositive.Likelihood {
	case "low", "medium", "high":
	default:
		return store.AnalysisResult{}, errInvalidOutput
	}
	summary, impact, remediation := strings.TrimSpace(o.Summary), strings.TrimSpace(o.Impact), strings.TrimSpace(o.Remediation)
	if summary == "" || remediation == "" || len(o.Evidence) > maxEvidence ||
		tooLong(summary, maxSummaryRunes) || tooLong(impact, maxImpactRunes) || tooLong(remediation, maxRemediationRunes) ||
		tooLong(o.FalsePositive.Reason, maxReasonRunes) {
		return store.AnalysisResult{}, errInvalidOutput
	}

	r := store.AnalysisResult{
		// 念のため出力もマスクする。AI にはマスク済みの入力しか渡していない。
		Summary: MaskText(summary), Impact: MaskText(impact), Remediation: MaskText(remediation),
		FPLikelihood: o.FalsePositive.Likelihood, FPReason: MaskText(strings.TrimSpace(o.FalsePositive.Reason)),
		Evidence: []store.Evidence{},
	}
	for _, e := range o.Evidence {
		if snip == nil || e.FilePath != snip.FilePath || e.Line < snip.StartLine || e.Line > snip.EndLine() || tooLong(e.Note, maxNoteRunes) {
			r.EvidenceDropped++
			continue
		}
		r.Evidence = append(r.Evidence, store.Evidence{FilePath: e.FilePath, Line: e.Line, Note: MaskText(strings.TrimSpace(e.Note))})
	}
	return r, nil
}

func tooLong(s string, n int) bool { return utf8.RuneCountInString(s) > n }

// stripCodeFence は ```json ... ``` で囲まれた出力から中身を取り出す。
func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	s = strings.TrimPrefix(s, "```")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if i := bytes.LastIndex([]byte(s), []byte("```")); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
