package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 検出結果のステータス、例外、対応期限の API（Issue #15）。
// 変更は利用者の操作だけで行う。AI の解析結果からこの API を呼ぶ経路は作らない（要件定義書 v3 制約事項、要件 7.8.7）。

// maxEvents は変更履歴を返す件数の上限。
const maxEvents = 100

func (s *Server) routesTracks(api *router) {
	api.handle("GET /api/findings/{id}/track", store.RoleViewer, s.getTrack)
	api.handle("PUT /api/findings/{id}/track", store.RoleMember, s.putTrack)
	api.handle("GET /api/scans/{id}/missing", store.RoleViewer, s.listMissing)
	api.handle("GET /api/scans/{id}/diff", store.RoleViewer, s.getDiff)
}

// expireExceptions は有効期限を過ぎた例外を未対応に戻す。読み出しの前に呼び、期限切れのまま表示しないようにする。
func (s *Server) expireExceptions(r *http.Request) {
	n, err := s.Store.ExpireExceptions(r.Context())
	if err != nil {
		s.Log.Error("expire exceptions", "requestId", requestIDFrom(r.Context()), "err", err)
		return
	}
	if n > 0 {
		s.Log.Info("例外の有効期限切れを未対応に戻しました", "requestId", requestIDFrom(r.Context()), "count", n)
	}
}

type trackResponse struct {
	Track  store.Track          `json:"track"`
	Events []store.FindingEvent `json:"events"`
}

// trackOf は検出結果の管理情報を返す。書いたら false。
func (s *Server) trackOf(w http.ResponseWriter, r *http.Request) (store.Finding, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return store.Finding{}, false
	}
	s.expireExceptions(r)
	f, err := s.Store.GetFinding(r.Context(), id)
	if s.storeError(w, r, err) {
		return store.Finding{}, false
	}
	if f.Track == nil {
		writeError(w, r, http.StatusConflict, "not_tracked", store.ErrNotTracked.Error())
		return store.Finding{}, false
	}
	return f, true
}

func (s *Server) writeTrack(w http.ResponseWriter, r *http.Request, t store.Track) {
	events, err := s.Store.ListFindingEvents(r.Context(), t.ID, maxEvents)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, trackResponse{Track: t, Events: events})
}

func (s *Server) getTrack(w http.ResponseWriter, r *http.Request) {
	f, ok := s.trackOf(w, r)
	if !ok {
		return
	}
	s.writeTrack(w, r, *f.Track)
}

func (s *Server) putTrack(w http.ResponseWriter, r *http.Request) {
	f, ok := s.trackOf(w, r)
	if !ok {
		return
	}
	var in store.TrackInput
	if !decodeJSON(w, r, &in) {
		return
	}
	t, fields, err := s.Store.UpdateTrack(r.Context(), f.Track.ID, in)
	var ie *store.TrackInputError
	if errors.As(err, &ie) {
		writeError(w, r, http.StatusBadRequest, "invalid_input", ie.Msg)
		return
	}
	if s.storeError(w, r, err) {
		return
	}
	if len(fields) > 0 {
		// 理由やメモの本文は顧客の情報を含みうるため、監査ログには変えた項目と新しいステータスだけを残す。
		s.audit(r, "finding.track.update", "finding_track", t.ID, "fields="+strings.Join(fields, ",")+" status="+t.Status)
	}
	s.writeTrack(w, r, t)
}

type missingResponse struct {
	listResponse[store.Finding]
	// PreviousScanID は比べた前回のスキャン。無ければ 0。
	PreviousScanID int64 `json:"previousScanId"`
}

// listMissing は前回のスキャンにあって今回のスキャンに無い検出結果を返す。修正済みへの自動変更はしない。
func (s *Server) listMissing(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	resp := missingResponse{listResponse: listResponse[store.Finding]{Items: []store.Finding{}, Offset: offset, Limit: limit}}
	s.expireExceptions(r)
	prev, err := s.previousRun(r, run)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if prev == 0 {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	items, total, err := s.Store.MissingFindings(r.Context(), id, prev, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	resp.Items, resp.Total, resp.PreviousScanID = items, total, prev
	writeJSON(w, http.StatusOK, resp)
}

// previousRun は run と比べる前回のスキャンの ID を返す。run が終わっていない、または失敗したとき、前回が無いときは 0。
// 差分（新規と消えた検出）はすべてこの基準で比べる。
func (s *Server) previousRun(r *http.Request, run store.ScanRun) (int64, error) {
	if run.Status != store.StatusSucceeded && run.Status != store.StatusPartial {
		return 0, nil
	}
	return s.Store.PreviousScanRun(r.Context(), run.ID)
}

type diffResponse struct {
	// PreviousScanID は比べた前回のスキャン。無ければ 0 で、件数もすべて 0。
	PreviousScanID int64 `json:"previousScanId"`
	New            int   `json:"new"`
	Missing        int   `json:"missing"`
	// OutOfScope は、前回にあった検出のうち、今回の条件の外にあるため比べなかったものの件数（Issue #248）。
	OutOfScope int `json:"outOfScope"`
}

// getDiff は前回のスキャンとの差分の件数を返す（Issue #28）。
func (s *Server) getDiff(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	prev, err := s.previousRun(r, run)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	resp := diffResponse{PreviousScanID: prev}
	if prev != 0 {
		if resp.New, err = s.Store.CountNewFindings(r.Context(), id, prev); err != nil {
			s.internalError(w, r, err)
			return
		}
		if _, resp.Missing, err = s.Store.MissingFindings(r.Context(), id, prev, 0, 1); err != nil {
			s.internalError(w, r, err)
			return
		}
		if resp.OutOfScope, err = s.Store.OutOfScopeCount(r.Context(), id, prev); err != nil {
			s.internalError(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
