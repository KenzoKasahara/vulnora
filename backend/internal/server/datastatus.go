package server

import (
	"net/http"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// routesDataStatus は、update-db で取得したデータの状態の API（Issue #218）。見るだけなので閲覧者から呼べる。
func (s *Server) routesDataStatus(api *router) {
	api.handle("GET /api/data-status", store.RoleViewer, s.getDataStatus)
}

// getDataStatus は、update-db で取得したデータの取得日時と古さ、イメージの有無を返す。外部とは通信しない。
func (s *Server) getDataStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Scanner.DataStatus(r.Context(), s.now()))
}
