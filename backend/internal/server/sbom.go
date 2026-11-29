package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// sbomFormats は、ダウンロードできる SBOM の形式（Issue #122、#126）。
var sbomFormats = map[string]struct{ contentType, ext string }{
	"cyclonedx": {"application/vnd.cyclonedx+json", "cdx.json"},
	"spdx":      {"application/spdx+json", "spdx.json"},
}

func (s *Server) routesSBOM(api *router) {
	api.handle("GET /api/scans/{id}/sbom", store.RoleViewer, s.getSBOM)
}

// getSBOM は、スキャンが残した SBOM を返す（Issue #122）。
// 既定（format=cyclonedx）は、保存してある CycloneDX の JSON をそのまま返す。
// format=spdx のときは、保存してある CycloneDX を隔離したコンテナで SPDX の JSON に変換して返す（Issue #126）。
// 保存してある SBOM は書き換えない（再照合は CycloneDX のまま使う）。
// ファイル名はサーバーが決める。シンボリックリンクなど通常のファイルでないものは返さない。出力したことを監査ログに残す。
func (s *Server) getSBOM(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "cyclonedx"
	}
	kind, ok := sbomFormats[format]
	if !ok {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "format は cyclonedx か spdx にしてください")
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	if !run.HasSBOM {
		writeError(w, r, http.StatusNotFound, "no_sbom", "このスキャンには SBOM がありません")
		return
	}
	var body []byte
	if format == "spdx" {
		body, err = s.Scanner.ConvertSBOMToSPDX(r.Context(), run.ProjectID, run.ID)
	} else {
		body, err = s.Scanner.ReadSBOM(run.ProjectID, run.ID)
	}
	switch {
	case errors.Is(err, scan.ErrSBOMNotFound):
		writeError(w, r, http.StatusNotFound, "no_sbom", "このスキャンには SBOM がありません")
		return
	case errors.Is(err, scan.ErrSPDXImageMissing):
		writeError(w, r, http.StatusServiceUnavailable, "spdx_unavailable", scan.ErrSPDXImageMissing.Error())
		return
	case errors.Is(err, scan.ErrSPDXFailed):
		s.Log.Error("convert sbom to spdx", "requestId", requestIDFrom(r.Context()), "scanRunId", run.ID, "err", err)
		writeError(w, r, http.StatusInternalServerError, "spdx_failed", "SPDX に変換できませんでした。Docker が起動しているか確認してください")
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}

	name := fmt.Sprintf("vulnora-sbom-p%d-scan%d.%s", run.ProjectID, run.ID, kind.ext)
	s.audit(r, "sbom.export", "scan_run", run.ID, "format="+format)
	w.Header().Set("Content-Type", kind.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
