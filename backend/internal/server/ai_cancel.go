package server

import (
	"context"
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// AI の解析と判定を中止する API（Issue #140）。待機中と実行中のものを中止し、中止した件数を返す。
// 中止するものが無くてもエラーにしない（画面の表示が古く、すでに終わっていた場合など）。
// 状態を変える API なので、受け付けと同じくメンバー以上にする。

func (s *Server) routesAICancel(api *router) {
	api.handle("POST /api/findings/{id}/analyses/cancel", store.RoleMember, s.cancelFindingAnalyses)
	api.handle("POST /api/scans/{id}/analyses/cancel", store.RoleMember, s.cancelRunAnalyses)
	api.handle("POST /api/findings/{id}/judgements/cancel", store.RoleMember, s.cancelFindingJudgements)
	api.handle("POST /api/scans/{id}/judgements/cancel", store.RoleMember, s.cancelRunJudgements)
}

type cancelResp struct {
	Canceled int `json:"canceled"`
}

func (s *Server) cancelFindingAnalyses(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	s.cancelAI(w, r, "analysis.cancel", "finding", id, s.Analyzer.CancelFinding)
}

func (s *Server) cancelRunAnalyses(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scanRunID(w, r)
	if !ok {
		return
	}
	s.cancelAI(w, r, "analysis.cancel_batch", "scan_run", id, s.Analyzer.CancelRun)
}

func (s *Server) cancelFindingJudgements(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	s.cancelAI(w, r, "judgement.cancel", "finding", id, s.Analyzer.CancelFindingJudgements)
}

func (s *Server) cancelRunJudgements(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scanRunID(w, r)
	if !ok {
		return
	}
	s.cancelAI(w, r, "judgement.cancel_batch", "scan_run", id, s.Analyzer.CancelRunJudgements)
}

// scanRunID はパスのスキャン ID を読み、スキャンがあるかを確かめる。
func (s *Server) scanRunID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return 0, false
	}
	if _, err := s.Store.GetScanRun(r.Context(), id); s.storeError(w, r, err) {
		return 0, false
	}
	return id, true
}

// cancelAI は cancel を呼び、中止したものがあれば監査ログに残して、件数を返す。
func (s *Server) cancelAI(w http.ResponseWriter, r *http.Request, action, target string, id int64,
	cancel func(context.Context, int64) (int, error)) {
	n, err := cancel(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if n > 0 {
		s.audit(r, action, target, id, "canceled="+strconv.Itoa(n))
	}
	writeJSON(w, http.StatusOK, cancelResp{Canceled: n})
}
