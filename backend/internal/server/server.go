// Package server は API と画面の配信を行う。①ローカルの待ち受けは 127.0.0.1 のみ（要件定義書 v4「ホスティング先」）。
// ②セルフホストでは、公開の URL（PublicURL）の Host だけを受け付ける（Issue #88）。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/auth"
	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
	"github.com/KenzoKasahara/vulnora/backend/internal/upload"
	"github.com/KenzoKasahara/vulnora/backend/internal/workspace"
)

// 一覧の既定件数と上限。
const (
	defaultLimit = 100
	maxLimit     = 500
)

// Server は HTTP ハンドラをまとめる。
type Server struct {
	Store    *store.Store
	WS       *workspace.Workspace
	Scanner  *scan.Scanner
	Analyzer *ai.Analyzer
	Ingester *upload.Ingester
	// Credentials は外部 AI の API キーの保存先（①は OS の資格情報ストア、②は鍵で暗号化して DB。Issue #101、#88）。
	Credentials credential.Store
	// Setup は、最初のアカウント用の1回限りのコード（Issue #79）。
	Setup *auth.SetupCodes
	// SecretKey は、TOTP のキーを暗号化して DB に置くための鍵（データ保存先の鍵ファイル。Issue #81）。
	SecretKey []byte
	// Throttle は、ログインの失敗が続いたときの待ち時間を管理する。
	Throttle *auth.Throttle
	// Now は現在の時刻を返す。nil なら time.Now。テストでセッションの期限を確かめるために差し替える。
	Now  func() time.Time
	Port int
	// PublicURL は、②セルフホストの公開の URL（https）。nil なら①ローカル（Issue #88）。
	// ②では、受け付ける Host と Origin をこれだけにし、Cookie に Secure を付け、ヘルスチェックを出す。
	PublicURL *url.URL
	// routes は、登録した API の経路と、必要なロール。Handler が埋める。テストで、全経路のロールを確かめるために使う。
	routes []routeInfo
	// removeProjectFiles は、プロジェクトのファイルを消す。nil なら WS.RemoveProject。テストで、削除の失敗を起こすために差し替える。
	removeProjectFiles func(projectID int64) error
	// candidates は、構成図の候補を探した結果（直近の1プロジェクト分。Issue #371、diagram_cache.go）。
	candidates candidateCache
	// generateMu は、構成図の自動生成を、プロセス全体で同時に1つにする（Issue #404）。実行中に来た要求は待たせずに断る。
	generateMu sync.Mutex
	// candidatesMu は、構成図の候補の探索を、プロセス全体で同時に1つにする（Issue #406）。持っている結果を返すときは取らない。
	candidatesMu sync.Mutex
	Web          fs.FS // 画面のビルド成果物。nil なら画面を配信しない
	// bodyTimeout は、本文を読み終えるまでの上限。0 なら BodyReadTimeout（Issue #362）。テストで短くする。
	bodyTimeout time.Duration
	Log         *slog.Logger
}

// Handler はミドルウェアを含む HTTP ハンドラを返す。
func (s *Server) Handler() http.Handler {
	api := &router{s: s, mux: http.NewServeMux()}
	api.handle("GET /api/projects", store.RoleViewer, s.listProjects)
	api.handle("POST /api/projects", store.RoleMember, s.createProject)
	api.handle("GET /api/projects/{id}", store.RoleViewer, s.getProject)
	api.handle("PUT /api/projects/{id}", store.RoleMember, s.updateProject)
	api.handle("DELETE /api/projects/{id}", store.RoleAdmin, s.deleteProject)
	api.handle("GET /api/projects/{id}/scan-scope", store.RoleViewer, s.getScanScope)
	api.handle("PUT /api/projects/{id}/scan-scope", store.RoleMember, s.putScanScope)
	api.handle("GET /api/projects/{id}/uploads", store.RoleViewer, s.listUploads)
	api.handle("POST /api/projects/{id}/uploads", store.RoleMember, s.createUpload)
	api.handle("DELETE /api/projects/{id}/uploads/{uploadId}", store.RoleMember, s.deleteUpload)
	api.handle("GET /api/projects/{id}/scans", store.RoleViewer, s.listScans)
	api.handle("POST /api/projects/{id}/scans", store.RoleMember, s.createScan)
	api.handle("POST /api/projects/{id}/recheck", store.RoleMember, s.createRecheck)
	api.handle("GET /api/scans/{id}", store.RoleViewer, s.getScan)
	api.handle("POST /api/scans/{id}/retry", store.RoleMember, s.retryScan)
	api.handle("GET /api/scans/{id}/findings", store.RoleViewer, s.listFindings)
	s.routesAI(api)
	s.routesAIExternal(api)
	s.routesTracks(api)
	s.routesReport(api)
	s.routesSBOM(api)
	s.routesDiagram(api)
	s.routesDocuments(api)
	s.routesJudgements(api)
	s.routesAICancel(api)
	s.routesPriority(api)
	s.routesDataStatus(api)
	s.routesAuth(api)
	s.routesUsers(api)
	s.routesTOTP(api)
	s.routesAudit(api)
	api.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "見つかりません")
	})
	s.routes = api.routes

	root := http.NewServeMux()
	// 認証、Origin の検証、組織の突き合わせは、個別のハンドラではなくここで行う。
	// ロールの確認は、経路を登録するとき（router.handle）に、経路ごとに必ず指定する。
	hosts, origins := allowedHosts(s.Port, s.PublicURL)
	root.Handle("/api/", noStore(s.requireAuth(originCheck(origins, s.orgScope(api.mux)))))
	root.Handle("/", s.webHandler())

	top := http.NewServeMux()
	top.Handle("/", hostCheck(hosts, root))
	if s.PublicURL != nil {
		// ②のヘルスチェック。ログインなしで呼べる唯一の API（2026-11-13 に利用者と合意）。
		// Docker やロードバランサーは公開の名前以外の Host で呼ぶので、Host の検証の外に置く。「ok」以外の情報は返さない。
		top.Handle("GET /healthz", noStore(http.HandlerFunc(s.healthz)))
	}
	return withRequestID(s.Log, securityHeaders(bodyReadDeadline(s.bodyReadTimeout(), top)))
}

// healthz は、DB に届けば {"status":"ok"} を返す。届かなければ 503 を返し、理由はログにだけ書く。
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		s.Log.Error("healthz", "requestId", requestIDFrom(r.Context()), "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// webHandler は画面を配信する。存在しないパスは index.html を返す（SPA）。
func (s *Server) webHandler() http.Handler {
	if s.Web == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("画面がビルドされていません。frontend/ で npm run build を実行してから、バックエンドをビルドし直してください。\n"))
		})
	}
	files := http.FileServerFS(s.Web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "許可されていないメソッドです")
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(s.Web, p); err != nil {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			files.ServeHTTP(w, r2)
			return
		}
		files.ServeHTTP(w, r)
	})
}

// --- プロジェクト ---

// projectReq はプロジェクトの作成と変更で受け取る項目。変更では全項目を送る（送らなかった目標日は未設定になる）。
type projectReq struct {
	Name       string `json:"name"`
	TargetDate string `json:"targetDate"` // YYYY-MM-DD。空なら未設定
}

// input は入力値を検証して store.ProjectInput にする。問題があれば利用者向けの理由を返す。
func (req projectReq) input() (store.ProjectInput, string) {
	in := store.ProjectInput{Name: strings.TrimSpace(req.Name), TargetDate: strings.TrimSpace(req.TargetDate)}
	if msg := validateName(in.Name); msg != "" {
		return in, msg
	}
	if in.TargetDate != "" && !store.ValidDate(in.TargetDate) {
		return in, "目標日は YYYY-MM-DD の形式の日付にしてください"
	}
	return in, ""
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListProjects(r.Context(), organizationID(r), offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	var req projectReq
	if !decodeJSON(w, r, &req) {
		return
	}
	in, msg := req.input()
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	p, err := s.Store.CreateProject(r.Context(), organizationID(r), in)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.WS.CreateProject(p.ID); err != nil {
		// 同じ番号のフォルダーが残っていれば、作った行を取り消す（Issue #144）。古いファイルに触れず、スキャンに混ぜないため。
		// 番号は使い回さないので、残ったフォルダーを片付ければ次は作れる。
		if derr := s.Store.DeleteProject(r.Context(), p.ID); derr != nil {
			s.Log.Error("rollback project", "requestId", requestIDFrom(r.Context()), "projectId", p.ID, "err", derr)
		}
		if errors.Is(err, workspace.ErrProjectDirExists) {
			s.Log.Error("project dir already exists", "requestId", requestIDFrom(r.Context()), "projectId", p.ID)
			writeError(w, r, http.StatusConflict, "project_dir_exists",
				"データ保存先に、同じ番号のプロジェクトのフォルダーが残っているため作れません。サーバーを再起動すると、片付けるフォルダーが表示されます")
			return
		}
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "project.create", "project", p.ID, "")
	writeJSON(w, http.StatusCreated, p)
}

func validateName(name string) string {
	if name == "" {
		return "プロジェクト名を入力してください"
	}
	if utf8.RuneCountInString(name) > 100 {
		return "プロジェクト名は100文字以内にしてください"
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "プロジェクト名に制御文字は使えません"
		}
	}
	return ""
}

func (s *Server) getProject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.Store.GetProject(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// updateProject はプロジェクトの名前と目標日を変更する。変わった項目の名前だけを監査ログに残す。
func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req projectReq
	if !decodeJSON(w, r, &req) {
		return
	}
	in, msg := req.input()
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, "invalid_input", msg)
		return
	}
	p, changed, err := s.Store.UpdateProject(r.Context(), id, in)
	if s.storeError(w, r, err) {
		return
	}
	if len(changed) > 0 {
		s.audit(r, "project.update", "project", id, strings.Join(changed, ","))
	}
	writeJSON(w, http.StatusOK, p)
}

// deleteProject はプロジェクトと、アップロード、生出力、一時ファイル、DB の関連レコードをすべて削除する。
// 監査ログには削除した事実だけを残す（要件定義書 v3「データの保持期間」）。
func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetProject(r.Context(), id); s.storeError(w, r, err) {
		return
	}
	active, err := s.Store.HasActiveScan(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if active {
		writeError(w, r, http.StatusConflict, "scan_active", "スキャンの実行中は削除できません")
		return
	}
	if err := s.Store.DeleteProject(r.Context(), id); s.storeError(w, r, err) {
		return
	}
	defer s.candidates.forget(id) // ファイルを消し終えたあとに、持っている結果を消す（Issue #371）
	remove := s.WS.RemoveProject
	if s.removeProjectFiles != nil {
		remove = s.removeProjectFiles
	}
	// DB から消したら、ファイルの削除に失敗しても、消した事実を監査ログに残す（Issue #364）。
	if err := remove(id); err != nil {
		s.Log.Error("remove project files", "requestId", requestIDFrom(r.Context()), "projectId", id, "err", err)
		s.audit(r, "project.delete", "project", id, "files=failed")
		writeError(w, r, http.StatusInternalServerError, "remove_failed", "DB からは削除しましたが、ファイルの一部を削除できませんでした")
		return
	}
	s.audit(r, "project.delete", "project", id, "")
	w.WriteHeader(http.StatusNoContent)
}

// --- アップロード ---

func (s *Server) listUploads(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListUploads(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// createUpload は multipart の "file" を1つ受け取る。
// ParseMultipartForm は OS の共有一時ディレクトリを使うため使わず、ストリームで読む。
// replace=true のときは、取り込みに成功してから、同じプロジェクトのほかのアップロードを削除する（Issue #42）。
func (s *Server) createUpload(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	var replace bool
	switch r.URL.Query().Get("replace") {
	case "", "false":
	case "true":
		replace = true
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_input", "replace は true か false で指定してください")
		return
	}
	if active, err := s.Store.HasActiveScan(r.Context(), id); err != nil {
		s.internalError(w, r, err)
		return
	} else if active {
		writeError(w, r, http.StatusConflict, "scan_active", "スキャンの実行中はアップロードできません")
		return
	}
	// 最大 2GB を受け付けるので、本文を読む時間の上限を外す。ログインとロールの確認を通ったあとにだけ外す（Issue #362）。
	clearBodyReadDeadline(w)
	// multipart の区切りやヘッダーの分だけ余裕を持たせる。
	r.Body = http.MaxBytesReader(w, r.Body, s.Ingester.MaxUploadBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "multipart/form-data で送ってください")
		return
	}
	for {
		part, err := mr.NextPart()
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "file フィールドがありません")
			return
		}
		if part.FormName() != "file" {
			part.Close()
			continue
		}
		u, err := s.Ingester.Ingest(r.Context(), id, part.FileName(), part)
		part.Close()
		if err != nil {
			var maxErr *http.MaxBytesError
			switch {
			case errors.As(err, &maxErr):
				writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "ファイルサイズが上限（2GB）を超えています")
			case upload.IsInvalid(err):
				writeError(w, r, http.StatusBadRequest, "invalid_upload", err.Error())
			default:
				s.internalError(w, r, err)
			}
			return
		}
		// 監査ログにはファイル名を残さない（顧客の情報を含みうるため）。
		s.audit(r, "upload.create", "upload", u.ID, "kind="+u.Kind)
		if replace && !s.removeOtherUploads(w, r, id, u.ID) {
			return
		}
		writeJSON(w, http.StatusCreated, u)
		return
	}
}

// removeOtherUploads は keepID 以外のアップロードを削除する（Issue #42）。
// 失敗したときはエラーを書き込んで false を返す。新しい版は取り込み済みなので、残った古い版は一覧から削除できる。
func (s *Server) removeOtherUploads(w http.ResponseWriter, r *http.Request, projectID, keepID int64) bool {
	defer s.candidates.forget(projectID) // ファイルを消し終えたあとに、持っている結果を消す（Issue #371）
	// 取り込みの間にスキャンが始まっていたら、ツールが読んでいる途中のファイルを消さない。
	if active, err := s.Store.HasActiveScan(r.Context(), projectID); err != nil {
		s.internalError(w, r, err)
		return false
	} else if active {
		writeError(w, r, http.StatusConflict, "scan_active", "新しい版は取り込みましたが、スキャンの実行中のため古い版を削除できませんでした。スキャンが終わってから、一覧で古い版を削除してください")
		return false
	}
	for {
		items, _, err := s.Store.ListUploads(r.Context(), projectID, 0, maxLimit)
		if err != nil {
			s.internalError(w, r, err)
			return false
		}
		removed := 0
		for _, old := range items {
			if old.ID == keepID {
				continue
			}
			if _, err := s.Store.DeleteUpload(r.Context(), projectID, old.ID); err != nil {
				s.internalError(w, r, err)
				return false
			}
			if err := s.WS.RemoveUpload(projectID, old.ID, old.StoredName); err != nil {
				s.Log.Error("remove upload files", "requestId", requestIDFrom(r.Context()), "projectId", projectID, "uploadId", old.ID, "err", err)
				writeError(w, r, http.StatusInternalServerError, "remove_failed", "新しい版は取り込みましたが、古い版のファイルの一部を削除できませんでした")
				return false
			}
			// 監査ログには消した事実だけを残し、ファイル名は残さない（顧客の情報を含みうるため）。
			s.audit(r, "upload.delete", "upload", old.ID, "project="+strconv.FormatInt(projectID, 10)+" replaced_by="+strconv.FormatInt(keepID, 10))
			removed++
		}
		if removed == 0 {
			return true
		}
	}
}

// deleteUpload はアップロードを1件削除する（Issue #17）。古い版を消してから再スキャンすると、古い版の検出が出なくなる。
// 過去のスキャンの検出結果と生出力は残す（スキャンの履歴として見られるように）。
func (s *Server) deleteUpload(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	uploadID, err := strconv.ParseInt(r.PathValue("uploadId"), 10, 64)
	if err != nil || uploadID <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "アップロードの ID が不正です")
		return
	}
	// スキャン中に消すと、ツールが読んでいる途中のファイルが消える。
	if active, err := s.Store.HasActiveScan(r.Context(), id); err != nil {
		s.internalError(w, r, err)
		return
	} else if active {
		writeError(w, r, http.StatusConflict, "scan_active", "スキャンの実行中は削除できません")
		return
	}
	u, err := s.Store.DeleteUpload(r.Context(), id, uploadID)
	if s.storeError(w, r, err) {
		return
	}
	defer s.candidates.forget(id) // ファイルを消し終えたあとに、持っている結果を消す（Issue #371）
	if err := s.WS.RemoveUpload(id, u.ID, u.StoredName); err != nil {
		s.Log.Error("remove upload files", "requestId", requestIDFrom(r.Context()), "projectId", id, "uploadId", u.ID, "err", err)
		writeError(w, r, http.StatusInternalServerError, "remove_failed", "DB からは削除しましたが、ファイルの一部を削除できませんでした")
		return
	}
	// 監査ログには消した事実だけを残し、ファイル名は残さない（顧客の情報を含みうるため）。
	s.audit(r, "upload.delete", "upload", u.ID, "project="+strconv.FormatInt(id, 10))
	w.WriteHeader(http.StatusNoContent)
}

// --- スキャン ---

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListScanRuns(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	runID, err := s.Scanner.Enqueue(r.Context(), id)
	switch {
	case errors.Is(err, scan.ErrScanActive):
		writeError(w, r, http.StatusConflict, "scan_active", err.Error())
		return
	case errors.Is(err, scan.ErrNoSource):
		writeError(w, r, http.StatusBadRequest, "no_source", err.Error())
		return
	case errors.Is(err, scan.ErrInvalidScope):
		writeError(w, r, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "scan.create", "scan_run", runID, "")
	run, err := s.Store.GetScanRun(r.Context(), runID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

// createRecheck は、プロジェクトの最も新しい終わったスキャンを元に、SBOM と脆弱性 DB の照合だけをやり直すよう受け付ける（Issue #76）。
// コードは読み直さない。新しいスキャンとして記録し、元のスキャンは書き換えない。
func (s *Server) createRecheck(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	runID, err := s.Scanner.Recheck(r.Context(), id)
	switch {
	case errors.Is(err, scan.ErrScanActive):
		writeError(w, r, http.StatusConflict, "scan_active", err.Error())
		return
	case errors.Is(err, store.ErrNoSBOM):
		writeError(w, r, http.StatusConflict, "no_sbom", err.Error())
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), runID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	detail := ""
	if run.BaseRunID != nil {
		detail = "base=" + strconv.FormatInt(*run.BaseRunID, 10)
	}
	s.audit(r, "scan.recheck", "scan_run", runID, detail)
	writeJSON(w, http.StatusAccepted, run)
}

// retryScan は、終わったスキャンの失敗したツールだけをやり直すよう受け付ける（Issue #54）。
// 成功したツールの結果は変えない。スキャンのあとにソースが変わっていたら断る。
func (s *Server) retryScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n, err := s.Scanner.Retry(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.storeError(w, r, err)
		return
	case errors.Is(err, scan.ErrScanActive):
		writeError(w, r, http.StatusConflict, "scan_active", err.Error())
		return
	case errors.Is(err, store.ErrNothingToRetry):
		writeError(w, r, http.StatusConflict, "nothing_to_retry", err.Error())
		return
	case errors.Is(err, scan.ErrSourceChanged), errors.Is(err, scan.ErrSourceUnknown):
		writeError(w, r, http.StatusConflict, "source_changed", err.Error())
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "scan.retry", "scan_run", id, "tools="+strconv.Itoa(n))
	run, err := s.Store.GetScanRun(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	run, err := s.Store.GetScanRun(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, run)
}

var validCategories = map[string]bool{
	scan.CategorySAST: true, scan.CategorySCA: true, scan.CategoryIaC: true, scan.CategorySecrets: true,
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	f := store.FindingFilter{Offset: offset, Limit: limit}
	switch q.Get("change") {
	case "":
	case "new":
		f.OnlyNew = true
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_input", "change は new だけです")
		return
	}
	// category、priority、status は、カンマ区切りで複数の値を受ける（Issue #116）。
	for _, c := range listParam(q.Get("category")) {
		if !validCategories[c] {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "category は sast、sca、iac、secrets のいずれかです")
			return
		}
		f.Categories = append(f.Categories, c)
	}
	for _, p := range listParam(q.Get("priority")) {
		n, err := strconv.Atoi(p)
		if err != nil || !store.ValidPriority(n) {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "priority は 0〜3 です")
			return
		}
		f.Priorities = append(f.Priorities, n)
	}
	for _, st := range listParam(q.Get("status")) {
		if !store.TrackStatuses[st] {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "status は open、in_progress、fixed、accepted、false_positive のいずれかです")
			return
		}
		f.Statuses = append(f.Statuses, st)
	}
	if f.PrevRunID, err = s.previousRun(r, run); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.expireExceptions(r)
	items, total, err := s.Store.ListFindings(r.Context(), id, f)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// --- 共通 ---

// listParam は、カンマ区切りの値を分ける。空なら nil。重複は1つにまとめる。
// 値は呼び出し元で検証する（空の値も不正として扱われる）。
func listParam(v string) []string {
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) projectID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return 0, false
	}
	if _, err := s.Store.GetProject(r.Context(), id); s.storeError(w, r, err) {
		return 0, false
	}
	return id, true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "ID が不正です")
		return 0, false
	}
	return id, true
}

func paging(w http.ResponseWriter, r *http.Request) (offset, limit int, ok bool) {
	q := r.URL.Query()
	offset, limit = 0, defaultLimit
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "offset が不正です")
			return 0, 0, false
		}
		offset = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "limit は 1〜500 です")
			return 0, 0, false
		}
		limit = n
	}
	return offset, limit, true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeError(w, r, http.StatusUnsupportedMediaType, "invalid_input", "Content-Type は application/json にしてください")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "JSON が不正です")
		return false
	}
	return true
}

type listResponse[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Offset int `json:"offset"`
	Limit  int `json:"limit"`
}

func writeList[T any](w http.ResponseWriter, items []T, total, offset, limit int) {
	writeJSON(w, http.StatusOK, listResponse[T]{Items: items, Total: total, Offset: offset, Limit: limit})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"requestId,omitempty"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	var b errorBody
	b.Error.Code, b.Error.Message, b.Error.RequestID = code, msg, requestIDFrom(r.Context())
	writeJSON(w, status, b)
}

// internalError は詳細をログにだけ出し、利用者にはリクエストIDだけを返す（要件定義書 v3「エラーハンドリング」）。
func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("internal error", "requestId", requestIDFrom(r.Context()), "path", r.URL.Path, "err", err)
	writeError(w, r, http.StatusInternalServerError, "internal", "内部エラーが発生しました")
}

// storeError は store のエラーを返す。エラーを書いたら true。
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "見つかりません")
	default:
		s.internalError(w, r, err)
	}
	return true
}

func (s *Server) audit(r *http.Request, action, targetType string, id int64, detail string) {
	if err := s.Store.AddAuditLog(r.Context(), action, targetType, id, detail); err != nil {
		s.Log.Error("audit log", "requestId", requestIDFrom(r.Context()), "err", err)
	}
}
