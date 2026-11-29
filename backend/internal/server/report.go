package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/report"
	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// maxReportFindings はレポートの集計に読む検出結果の上限。要件の想定（1万件）より多めにする。
const maxReportFindings = 20000

func (s *Server) routesReport(api *router) {
	api.handle("GET /api/scans/{id}/report", store.RoleViewer, s.getReport)
}

// getReport はスキャン結果のレポートを返す。既定は Marp 形式の Markdown（Issue #29）。
// format=pdf のときは、同じ Markdown を隔離したコンテナで PDF に変換して返す（Issue #40）。
// ファイル名はサーバーが決め、利用者やツールの文字列を含めない。出力したことを監査ログに残す。
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "pdf" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "format は md か pdf にしてください")
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	if run.Status != store.StatusSucceeded && run.Status != store.StatusPartial {
		writeError(w, r, http.StatusConflict, "scan_not_finished", "終わっていない、または失敗したスキャンのレポートは出力できません")
		return
	}
	project, err := s.Store.GetProject(r.Context(), run.ProjectID)
	if s.storeError(w, r, err) {
		return
	}
	prev, err := s.previousRun(r, run)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.expireExceptions(r)
	findings, total, err := s.Store.ListFindings(r.Context(), id, store.FindingFilter{PrevRunID: prev, Limit: maxReportFindings})
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	in := report.Input{Project: project, Run: run, PrevRunID: prev, Findings: findings, Truncated: total > len(findings), GeneratedAt: time.Now()}
	if prev != 0 {
		if in.NewCount, err = s.Store.CountNewFindings(r.Context(), id, prev); err != nil {
			s.internalError(w, r, err)
			return
		}
		if _, in.MissingCount, err = s.Store.MissingFindings(r.Context(), id, prev, 0, 1); err != nil {
			s.internalError(w, r, err)
			return
		}
		if in.OutOfScope, err = s.Store.OutOfScopeCount(r.Context(), id, prev); err != nil {
			s.internalError(w, r, err)
			return
		}
	}
	body := report.Render(in)
	contentType := "text/markdown; charset=utf-8"
	if format == "pdf" {
		body, err = s.Scanner.RenderPDF(r.Context(), project.ID, body)
		switch {
		case errors.Is(err, scan.ErrPDFImageMissing):
			writeError(w, r, http.StatusServiceUnavailable, "pdf_unavailable", scan.ErrPDFImageMissing.Error())
			return
		case err != nil:
			s.Log.Error("render pdf", "requestId", requestIDFrom(r.Context()), "scanRunId", run.ID, "err", err)
			writeError(w, r, http.StatusInternalServerError, "pdf_failed", "PDF に変換できませんでした。Docker が起動しているか確認してください")
			return
		}
		contentType = "application/pdf"
	}
	name := fmt.Sprintf("vulnora-report-p%d-scan%d-%s.%s", project.ID, run.ID, in.GeneratedAt.Local().Format("20060102"), format)
	s.audit(r, "report.export", "scan_run", run.ID, "format="+format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
