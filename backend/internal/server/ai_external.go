package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 外部 AI への送信の API（Issue #6。要件定義書 v4「AIへの送信範囲」）。
// 送信の判定、プレビュー、確認、送信ログは ai パッケージの経路（external.go）にまとめてあり、ここは受け付けて返すだけ。
//
//   - 外部送信の有効・無効、プロバイダとモデル、API キー（Issue #101）、呼び出しの上限（Issue #7）、
//     プロジェクトの機密区分・送信レベルを変えられるのは管理者だけ。API キーは画面のセッションからだけ保存・削除でき、値は返さない
//   - プレビューを作るのはメンバー以上。確認は、プレビューを作った本人が画面のセッションで行う（API トークンでは送れない）

func (s *Server) routesAIExternal(api *router) {
	api.handle("GET /api/settings/ai/external", store.RoleViewer, s.getExternalSettings)
	api.handle("PUT /api/settings/ai/external", store.RoleAdmin, s.putExternalSettings)
	api.handle("PUT /api/settings/ai/external/api-key", store.RoleAdmin, s.sessionOnly(s.putExternalAPIKey))
	api.handle("DELETE /api/settings/ai/external/api-key/{provider}", store.RoleAdmin, s.sessionOnly(s.deleteExternalAPIKey))
	api.handle("PUT /api/projects/{id}/ai-policy", store.RoleAdmin, s.putAIPolicy)
	api.handle("GET /api/projects/{id}/ai-transmissions", store.RoleViewer, s.listTransmissions)
	api.handle("POST /api/findings/{id}/external-previews", store.RoleMember, s.createExternalPreview)
	api.handle("POST /api/findings/{id}/external-previews/{transmissionId}/confirm", store.RoleMember, s.sessionOnly(s.confirmExternal))
}

// externalError は外部送信のエラーを返す。エラーを書いたら true。
func (s *Server) externalError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ai.ErrPayloadTooLarge):
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
	case errors.Is(err, ai.ErrAPIKeyInvalid):
		writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, ai.ErrAPIKeyMissing):
		writeError(w, r, http.StatusConflict, "api_key_required", err.Error())
	case errors.Is(err, ai.ErrNotPreviewOwner):
		writeError(w, r, http.StatusForbidden, "not_preview_owner", err.Error())
	case ai.IsExternalError(err):
		writeError(w, r, http.StatusConflict, "external_ai_unavailable", err.Error())
	case errors.Is(err, store.ErrTransmissionState):
		writeError(w, r, http.StatusConflict, "transmission_state", err.Error())
	case errors.Is(err, store.ErrAnalysisActive):
		writeError(w, r, http.StatusConflict, "analysis_active", err.Error())
	default:
		s.storeError(w, r, err)
	}
	return true
}

func (s *Server) getExternalSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.Analyzer.ExternalSettings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type putExternalSettingsReq struct {
	Enabled             *bool   `json:"enabled"`
	Provider            *string `json:"provider"`
	Model               *string `json:"model"`
	MaxTokensPerRequest *int    `json:"maxTokensPerRequest"`
	MaxRequestsPerDay   *int    `json:"maxRequestsPerDay"`
}

// putExternalSettings は、外部送信の有効・無効と、呼び出しの上限（Issue #7）を変える。指定した項目だけを変える。
func (s *Server) putExternalSettings(w http.ResponseWriter, r *http.Request) {
	var req putExternalSettingsReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Enabled == nil && req.Provider == nil && req.Model == nil && req.MaxTokensPerRequest == nil && req.MaxRequestsPerDay == nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "enabled、provider、model、maxTokensPerRequest、maxRequestsPerDay のどれかを指定してください")
		return
	}
	cur, err := s.Analyzer.ExternalSettings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	tokens, requests := cur.Limits.MaxTokensPerRequest, cur.Limits.MaxRequestsPerDay
	if req.MaxTokensPerRequest != nil {
		tokens = *req.MaxTokensPerRequest
	}
	if req.MaxRequestsPerDay != nil {
		requests = *req.MaxRequestsPerDay
	}
	if msg := ai.ValidateExternalLimits(tokens, requests); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	provider, model := cur.Provider, cur.Model
	if req.Provider != nil {
		provider = *req.Provider
	}
	if req.Model != nil {
		model = strings.TrimSpace(*req.Model)
	}
	configChanged := provider != cur.Provider || model != cur.Model
	if configChanged {
		if msg := ai.ValidateExternalConfig(provider, model); msg != "" {
			writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
			return
		}
	}
	var changed []string
	if configChanged {
		if err := s.Analyzer.SetExternalConfig(r.Context(), provider, model); err != nil {
			s.internalError(w, r, err)
			return
		}
		changed = append(changed, "provider="+provider, "model="+model)
	}
	if req.Enabled != nil && cur.Enabled != *req.Enabled {
		if err := s.Analyzer.SetExternalEnabled(r.Context(), *req.Enabled); err != nil {
			s.internalError(w, r, err)
			return
		}
		changed = append(changed, "enabled="+strconv.FormatBool(*req.Enabled))
	}
	if tokens != cur.Limits.MaxTokensPerRequest || requests != cur.Limits.MaxRequestsPerDay {
		if err := s.Analyzer.SetExternalLimits(r.Context(), tokens, requests); err != nil {
			s.internalError(w, r, err)
			return
		}
		changed = append(changed, "maxTokensPerRequest="+strconv.Itoa(tokens), "maxRequestsPerDay="+strconv.Itoa(requests))
	}
	if len(changed) > 0 {
		s.audit(r, "settings.ai_external.update", "settings", 0, strings.Join(changed, " "))
	}
	s.getExternalSettings(w, r)
}

type aiPolicyReq struct {
	Classification string `json:"classification"`
	SendLevel      string `json:"sendLevel"`
}

// putAIPolicy はプロジェクトの機密区分と送信レベルを変える。区分ごとの上限を超える送信レベルは拒否する。
func (s *Server) putAIPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	var req aiPolicyReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if msg := store.ValidateAIPolicy(req.Classification, req.SendLevel); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	p, changed, err := s.Store.UpdateProjectAIPolicy(r.Context(), id, req.Classification, req.SendLevel)
	if s.storeError(w, r, err) {
		return
	}
	if len(changed) > 0 {
		s.audit(r, "project.ai_policy.update", "project", id,
			strings.Join(changed, ",")+" classification="+p.Classification+" sendLevel="+p.SendLevel)
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) listTransmissions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListTransmissions(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// createExternalPreview は、検出結果を外部 AI に送る内容を組み立ててプレビューを返す。まだ送らない。
func (s *Server) createExternalPreview(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	who, _ := identityFrom(r.Context())
	pv, err := s.Analyzer.PreviewExternal(r.Context(), id, who.User.ID)
	if s.externalError(w, r, err) {
		return
	}
	s.audit(r, "ai.external.preview", "finding", id, "transmission="+strconv.FormatInt(pv.Transmission.ID, 10)+" level="+pv.Transmission.SendLevel)
	writeJSON(w, http.StatusCreated, pv)
}

// confirmExternal は、プレビューの内容を外部 AI に送る解析を登録する。
func (s *Server) confirmExternal(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingID(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("transmissionId"), 10, 64)
	if err != nil || tid <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "ID が不正です")
		return
	}
	// API キーを保存していないときは、送るときに入力してもらう（保存しない。送るまでメモリにだけ置く）。本文は省ける。
	var req confirmExternalReq
	if r.ContentLength != 0 && !decodeJSON(w, r, &req) {
		return
	}
	who, _ := identityFrom(r.Context())
	aid, err := s.Analyzer.ConfirmExternal(r.Context(), id, tid, who.User.ID, req.APIKey)
	if s.externalError(w, r, err) {
		return
	}
	s.audit(r, "ai.external.confirm", "finding", id, "transmission="+strconv.FormatInt(tid, 10))
	an, err := s.Store.GetAnalysis(r.Context(), aid)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, an)
}

type confirmExternalReq struct {
	APIKey string `json:"apiKey"`
}

type putAPIKeyReq struct {
	Provider string `json:"provider"`
	APIKey   string `json:"apiKey"`
}

// putExternalAPIKey は、外部 AI の API キーを資格情報ストアに保存する（Issue #101）。値は返さず、ログにも監査ログにも残さない。
func (s *Server) putExternalAPIKey(w http.ResponseWriter, r *http.Request) {
	var req putAPIKeyReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if !ai.IsExternalProvider(req.Provider) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "プロバイダは openai か anthropic にしてください")
		return
	}
	if msg := ai.ValidateAPIKey(req.APIKey); msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	if s.Credentials == nil {
		writeError(w, r, http.StatusServiceUnavailable, "credential_unavailable", "API キーの保存先がありません。送るときに API キーを入力してください")
		return
	}
	if err := s.Credentials.Set(ai.APIKeyRef(req.Provider), req.APIKey); err != nil {
		s.Log.Error("save credential", "requestId", requestIDFrom(r.Context()), "err", err)
		writeError(w, r, http.StatusServiceUnavailable, "credential_unavailable", "OS の資格情報ストアに API キーを保存できませんでした。送るときに API キーを入力してください")
		return
	}
	s.audit(r, "credential.save", "settings", 0, "kind=ai_api_key provider="+req.Provider)
	s.getExternalSettings(w, r)
}

// deleteExternalAPIKey は、保存した外部 AI の API キーを消す。
func (s *Server) deleteExternalAPIKey(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if !ai.IsExternalProvider(provider) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "プロバイダは openai か anthropic にしてください")
		return
	}
	if s.Credentials == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.Credentials.Delete(ai.APIKeyRef(provider)); err != nil && !errors.Is(err, credential.ErrNotFound) {
		s.Log.Error("delete credential", "requestId", requestIDFrom(r.Context()), "err", err)
		writeError(w, r, http.StatusServiceUnavailable, "credential_unavailable", "OS の資格情報ストアから API キーを消せませんでした")
		return
	}
	s.audit(r, "credential.delete", "settings", 0, "kind=ai_api_key provider="+provider)
	w.WriteHeader(http.StatusNoContent)
}
