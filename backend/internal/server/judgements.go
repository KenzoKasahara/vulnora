package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 構成図を考慮した優先度の判定の API（Issue #38）。
// 判定結果は提案として返すだけで、検出結果の優先度やステータスは変えない。

func (s *Server) routesJudgements(api *router) {
	api.handle("GET /api/findings/{id}/judgements", store.RoleViewer, s.listJudgements)
	api.handle("POST /api/findings/{id}/judgements", store.RoleMember, s.createJudgement)
	api.handle("POST /api/scans/{id}/judgements", store.RoleMember, s.createRunJudgements)
	api.handle("GET /api/scans/{id}/judgements/counts", store.RoleViewer, s.countRunJudgements)
}

func (s *Server) listJudgements(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListJudgements(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// judgeError は判定の受付のエラーを返す。エラーを書いたら true。
func (s *Server) judgeError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ai.ErrNoDiagram):
		writeError(w, r, http.StatusConflict, "no_diagram", err.Error())
	case errors.Is(err, store.ErrJudgementActive):
		writeError(w, r, http.StatusConflict, "judgement_active", err.Error())
	default:
		s.storeError(w, r, err)
	}
	return true
}

func (s *Server) createJudgement(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	jid, err := s.Analyzer.EnqueueJudgement(r.Context(), id)
	if s.judgeError(w, r, err) {
		return
	}
	s.audit(r, "judgement.create", "finding", id, "provider="+ai.ProviderLocal)
	j, err := s.Store.GetJudgement(r.Context(), jid)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (s *Server) createRunJudgements(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req createRunAnalysesReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.MaxPriority == nil || !store.ValidPriority(*req.MaxPriority) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "maxPriority は 0〜3 です")
		return
	}
	n, err := s.Analyzer.EnqueueRunJudgements(r.Context(), id, *req.MaxPriority)
	if s.judgeError(w, r, err) {
		return
	}
	s.audit(r, "judgement.create_batch", "scan_run", id, "provider="+ai.ProviderLocal+" maxPriority="+strconv.Itoa(*req.MaxPriority)+" queued="+strconv.Itoa(n))
	writeJSON(w, http.StatusAccepted, createRunAnalysesResp{Queued: n, Limit: ai.MaxBatch})
}

func (s *Server) countRunJudgements(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetScanRun(r.Context(), id); s.storeError(w, r, err) {
		return
	}
	c, err := s.Store.CountRunJudgements(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}
