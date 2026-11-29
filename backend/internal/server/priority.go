package server

import (
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// EPSS・KEV による優先度の加点の設定（Issue #52）。
// 閾値は次のスキャンから使う。過去のスキャン結果の優先度は変えない。

func (s *Server) routesPriority(api *router) {
	api.handle("GET /api/settings/priority", store.RoleViewer, s.getPrioritySettings)
	api.handle("PUT /api/settings/priority", store.RoleAdmin, s.putPrioritySettings)
}

type prioritySettingsResp struct {
	// EPSSThreshold 以上の EPSS を持つ検出は、優先度を1段階上げる。
	EPSSThreshold        float64 `json:"epssThreshold"`
	DefaultEPSSThreshold float64 `json:"defaultEpssThreshold"`
	// Intel は update-db で取得済みのデータの状態。取得していない項目は空。
	Intel intel.Status `json:"intel"`
}

func (s *Server) getPrioritySettings(w http.ResponseWriter, r *http.Request) {
	v, err := s.Scanner.EPSSThreshold(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, prioritySettingsResp{EPSSThreshold: v, DefaultEPSSThreshold: intel.DefaultEPSSThreshold, Intel: s.Scanner.IntelStatus()})
}

type putPrioritySettingsReq struct {
	// 0 は「未指定」と区別できないため、ポインタにする。
	EPSSThreshold *float64 `json:"epssThreshold"`
}

func (s *Server) putPrioritySettings(w http.ResponseWriter, r *http.Request) {
	var req putPrioritySettingsReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.EPSSThreshold == nil || !intel.ValidThreshold(*req.EPSSThreshold) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "epssThreshold は 0 より大きく 1 以下にしてください")
		return
	}
	if err := s.Scanner.SetEPSSThreshold(r.Context(), *req.EPSSThreshold); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "settings.priority.update", "settings", 0, "epssThreshold="+strconv.FormatFloat(*req.EPSSThreshold, 'f', -1, 64))
	s.getPrioritySettings(w, r)
}
