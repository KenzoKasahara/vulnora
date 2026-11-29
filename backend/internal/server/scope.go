package server

import (
	"net/http"

	"github.com/KenzoKasahara/vulnora/backend/internal/scanscope"
)

// scanScopeReq はスキャンの条件の保存で受け取る項目（Issue #248）。tools は必須、include と exclude は省略できる。
type scanScopeReq struct {
	Include []string  `json:"include"`
	Exclude []string  `json:"exclude"`
	Tools   *[]string `json:"tools"`
}

// getScanScope はプロジェクトのスキャンの条件を返す。条件を置いていなければ既定（全部）を返す。
func (s *Server) getScanScope(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	raw, err := s.Store.ScanScope(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	sc, err := scanscope.Decode(raw)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

// putScanScope はプロジェクトのスキャンの条件を保存する。スキャンの実行中でも保存してよい（実行中のスキャンは受け付けたときの写しを使う）。
// 監査ログには件数とツールだけを残し、パターンの文字列は残さない（ディレクトリ名に顧客の情報が入りうるため）。
func (s *Server) putScanScope(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	var req scanScopeReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Tools == nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "tools を指定してください")
		return
	}
	sc, msg := scanscope.Normalize(scanscope.Scope{Include: req.Include, Exclude: req.Exclude, Tools: *req.Tools})
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	changed, err := s.Store.SetScanScope(r.Context(), id, scanscope.Encode(sc))
	if s.storeError(w, r, err) {
		return
	}
	if changed {
		s.audit(r, "project.scan_scope.update", "project", id, sc.Summary())
	}
	writeJSON(w, http.StatusOK, sc)
}
