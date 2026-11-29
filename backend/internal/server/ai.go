package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// AI 解析の API（Issue #5）。AI の出力は提案として返すだけで、検出結果の優先度やステータスは変えない。

func (s *Server) routesAI(api *router) {
	api.handle("GET /api/findings/{id}/analyses", store.RoleViewer, s.listAnalyses)
	api.handle("POST /api/findings/{id}/analyses", store.RoleMember, s.createAnalysis)
	api.handle("POST /api/scans/{id}/analyses", store.RoleMember, s.createRunAnalyses)
	api.handle("GET /api/scans/{id}/analyses/counts", store.RoleViewer, s.countRunAnalyses)
	api.handle("GET /api/settings/ai", store.RoleViewer, s.getAISettings)
	api.handle("PUT /api/settings/ai", store.RoleAdmin, s.putAISettings)
	api.handle("GET /api/settings/ai/models", store.RoleViewer, s.listAIModels)
	api.handle("GET /api/prompts/{name}", store.RoleViewer, s.listPromptVersions)
	api.handle("POST /api/prompts/{name}", store.RoleAdmin, s.createPromptVersion)
}

func (s *Server) findingID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return 0, false
	}
	if _, err := s.Store.GetFinding(r.Context(), id); s.storeError(w, r, err) {
		return 0, false
	}
	return id, true
}

func (s *Server) listAnalyses(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListAnalyses(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// enqueueError は解析の受付のエラーを返す。エラーを書いたら true。
func (s *Server) enqueueError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ai.ErrNotConfigured):
		writeError(w, r, http.StatusConflict, "ai_not_configured", err.Error())
	case errors.Is(err, store.ErrAnalysisActive):
		writeError(w, r, http.StatusConflict, "analysis_active", err.Error())
	default:
		s.storeError(w, r, err)
	}
	return true
}

func (s *Server) createAnalysis(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	aid, err := s.Analyzer.EnqueueFinding(r.Context(), id)
	if s.enqueueError(w, r, err) {
		return
	}
	s.audit(r, "analysis.create", "finding", id, "provider="+ai.ProviderLocal)
	an, err := s.Store.GetAnalysis(r.Context(), aid)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, an)
}

type createRunAnalysesReq struct {
	// MaxPriority は対象にする優先度の下限（0〜3）。P0 は 0 なので、省略と区別するためにポインタにする。
	MaxPriority *int `json:"maxPriority"`
}

type createRunAnalysesResp struct {
	Queued int `json:"queued"`
	Limit  int `json:"limit"`
}

func (s *Server) createRunAnalyses(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetScanRun(r.Context(), id); s.storeError(w, r, err) {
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
	n, err := s.Analyzer.EnqueueRun(r.Context(), id, *req.MaxPriority)
	if s.enqueueError(w, r, err) {
		return
	}
	s.audit(r, "analysis.create_batch", "scan_run", id, "provider="+ai.ProviderLocal+" maxPriority="+strconv.Itoa(*req.MaxPriority)+" queued="+strconv.Itoa(n))
	writeJSON(w, http.StatusAccepted, createRunAnalysesResp{Queued: n, Limit: ai.MaxBatch})
}

func (s *Server) countRunAnalyses(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetScanRun(r.Context(), id); s.storeError(w, r, err) {
		return
	}
	c, err := s.Store.CountRunAnalyses(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// --- 設定 ---

func (s *Server) getAISettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.Analyzer.Settings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type putAISettingsReq struct {
	BaseURL string `json:"baseUrl"`
	Model   string `json:"model"`
	// JudgeModel は構成図を考慮した優先度の判定に使うモデル（Issue #38）。空なら既定値（nimble）にする。
	JudgeModel string `json:"judgeModel"`
	// VisionModel は構成図の画像の読み取りに使うモデル（Issue #70）。空なら既定値にする。
	VisionModel string `json:"visionModel"`
}

func (s *Server) putAISettings(w http.ResponseWriter, r *http.Request) {
	var req putAISettingsReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if msg := s.Analyzer.ValidateSettings(req.BaseURL, req.Model, req.JudgeModel, req.VisionModel); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	// 名前では分からないクラウドモデル（別名で写したものなど）を、接続先の Ollama に確かめる（Issue #131）。
	if msg := s.Analyzer.CheckModels(r.Context(), req.BaseURL, req.Model, req.JudgeModel, req.VisionModel); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if err := s.Analyzer.SaveSettings(r.Context(), req.BaseURL, req.Model, req.JudgeModel, req.VisionModel); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "settings.ai.update", "settings", 0, "")
	s.getAISettings(w, r)
}

type modelsResp struct {
	Models []string `json:"models"`
}

// listAIModels はローカル LLM で使えるモデルを返す。baseUrl を付けると、保存前の URL で問い合わせる。
func (s *Server) listAIModels(w http.ResponseWriter, r *http.Request) {
	models, err := s.Analyzer.Models(r.Context(), r.URL.Query().Get("baseUrl"))
	if err != nil {
		var pe *ai.ProviderError
		if errors.As(err, &pe) {
			writeError(w, r, http.StatusBadGateway, "ai_unavailable", pe.Msg)
			return
		}
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, modelsResp{Models: models})
}

// --- プロンプト ---

// 編集できるプロンプトの名前。
var promptNames = map[string]bool{ai.PromptFindingAnalysis: true}

func promptName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !promptNames[name] {
		writeError(w, r, http.StatusNotFound, "not_found", "見つかりません")
		return "", false
	}
	return name, true
}

func (s *Server) listPromptVersions(w http.ResponseWriter, r *http.Request) {
	name, ok := promptName(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListPromptVersions(r.Context(), name, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

type createPromptReq struct {
	SystemText string `json:"systemText"`
}

// createPromptVersion はプロンプトの新しい版を追加する。既存の版は変更しない。
func (s *Server) createPromptVersion(w http.ResponseWriter, r *http.Request) {
	name, ok := promptName(w, r)
	if !ok {
		return
	}
	var req createPromptReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if msg := ai.ValidatePromptText(req.SystemText); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	p, err := s.Store.AddPromptVersion(r.Context(), name, req.SystemText)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "prompt.create_version", "prompt", p.ID, "name="+name+" version="+strconv.Itoa(p.Version))
	writeJSON(w, http.StatusCreated, p)
}
