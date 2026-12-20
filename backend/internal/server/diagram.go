package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/diagram"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// システム構成図の API（Issue #37）。構成図はアプリ側（DB）で持ち、利用者のリポジトリには書き込まない。
func (s *Server) routesDiagram(api *router) {
	api.handle("GET /api/projects/{id}/diagram", store.RoleViewer, s.getDiagram)
	api.handle("POST /api/projects/{id}/diagram", store.RoleMember, s.createDiagram)
	api.handle("DELETE /api/projects/{id}/diagram", store.RoleMember, s.deleteDiagram)
	api.handle("GET /api/projects/{id}/diagram/candidates", store.RoleViewer, s.listDiagramCandidates)
	api.handle("POST /api/projects/{id}/diagram/upload", store.RoleMember, s.uploadDiagram)
	api.handle("GET /api/projects/{id}/diagram/download", store.RoleViewer, s.downloadDiagram)
	api.handle("POST /api/projects/{id}/diagram/image", store.RoleMember, s.uploadDiagramImage)
	api.handle("GET /api/projects/{id}/diagram/image", store.RoleViewer, s.getDiagramImage)
}

// diagramOriginLabels は入手元の呼び名。ダウンロードする Markdown に書く。
var diagramOriginLabels = map[string]string{
	store.DiagramOriginRepo:   "リポジトリにあった図",
	store.DiagramOriginUpload: "アップロードした図",
	store.DiagramOriginIaC:    "IaC から作成",
	store.DiagramOriginSource: "ソースから推定して作成",
	store.DiagramOriginImage:  "画像から AI で読み取った下書き",
}

func (s *Server) getDiagram(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDiagram(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// listDiagramCandidates は、取り込んだリポジトリの中から構成図の候補（Mermaid）を探して返す。
// 画面のプレビューにもシークレットの生値を出さない（Issue #183）。Mermaid も key も、diagram.FindCandidates が
// 伏せたあとの図から作ったもの（Issue #412）。選んだ図は、保存するときに saveDiagram がもう一度伏せる（何度かけても変わらない）。
func (s *Server) listDiagramCandidates(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	items, err := s.findCandidates(r.Context(), id)
	if !s.candidatesError(w, r, id, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// candidatesError は、候補の探索のエラーを応答に書く。続けてよければ true を返す（Issue #406）。
// 要求が取り消されていたら（接続が切れていたら）、応答は書かない。
func (s *Server) candidatesError(w http.ResponseWriter, r *http.Request, id int64, err error) bool {
	switch {
	case err == nil:
		return true
	case r.Context().Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		// 取り消しで打ち切ったときだけ。ほかのエラーは、接続が切れていても internalError で記録する。
		s.Log.Info("diagram candidates search canceled", "requestId", requestIDFrom(r.Context()), "projectId", id)
	case errors.Is(err, errCandidatesBusy):
		writeError(w, r, http.StatusConflict, "candidates_busy", err.Error())
	default:
		s.internalError(w, r, err)
	}
	return false
}

// diagramReq は構成図を用意する方法。
type diagramReq struct {
	// Source は "repo"（リポジトリにあった図を使う）か "generate"（IaC やソースから作成する）。
	Source string `json:"source"`
	// Key は Source が "repo" のとき、候補の一覧で返した key。パスは受け取らない。
	Key string `json:"key"`
}

// createDiagram は構成図を用意して保存する。すでにあれば置き換える。
func (s *Server) createDiagram(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	var req diagramReq
	if !decodeJSON(w, r, &req) {
		return
	}
	d := store.Diagram{ProjectID: id}
	switch req.Source {
	case "repo":
		if len(req.Key) != 32 {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "key が不正です")
			return
		}
		items, err := s.findCandidates(r.Context(), id)
		if !s.candidatesError(w, r, id, err) {
			return
		}
		found := false
		for _, c := range items {
			if c.Key == req.Key {
				d.Origin, d.Mermaid, d.SourcePath, found = store.DiagramOriginRepo, c.Mermaid, c.Path, true
				break
			}
		}
		if !found {
			writeError(w, r, http.StatusNotFound, "candidate_not_found", "選んだ構成図が見つかりません。候補を探し直してください")
			return
		}
	case "generate":
		if req.Key != "" {
			writeError(w, r, http.StatusBadRequest, "invalid_input", "key は source が repo のときだけ指定できます")
			return
		}
		// 細工した IaC では読むのに数分かかりうるので、同時に1つにし、接続が切れたら打ち切る（Issue #404）。
		if !s.generateMu.TryLock() {
			writeError(w, r, http.StatusConflict, "generate_busy", "ほかの構成図を生成しています。終わってからもう一度試してください")
			return
		}
		// 生成の途中で panic しても、ロックが残って以後ずっと断ることにならないよう、defer で外す。
		g, err := func() (diagram.Generated, error) {
			defer s.generateMu.Unlock()
			return diagram.Generate(r.Context(), s.WS.SourceDir(id))
		}()
		if r.Context().Err() != nil {
			// 利用者が要求を取り消した（接続を切った）。応答は誰も受け取らない。
			s.Log.Info("diagram generation canceled", "requestId", requestIDFrom(r.Context()), "projectId", id)
			return
		}
		if errors.Is(err, diagram.ErrNothingFound) {
			writeError(w, r, http.StatusUnprocessableEntity, "nothing_found", err.Error())
			return
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		text, err := diagram.Normalize(g.Mermaid)
		if err != nil {
			s.internalError(w, r, fmt.Errorf("generated diagram: %w", err))
			return
		}
		d.Origin, d.Mermaid, d.Inferred = g.Origin, text, g.Inferred
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_input", "source は repo か generate にしてください")
		return
	}
	s.saveDiagram(w, r, d)
}

// uploadDiagram は multipart の "file" で構成図（.mmd か、Mermaid のコードブロックを含む .md）を受け取る。
// ファイルそのものは保存せず、検証した Mermaid のテキストだけを DB に持つ。
func (s *Server) uploadDiagram(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	// multipart の区切りやヘッダーの分だけ余裕を持たせる。
	r.Body = http.MaxBytesReader(w, r.Body, diagram.MaxUploadBytes+64<<10)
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
		data, err := io.ReadAll(io.LimitReader(part, diagram.MaxUploadBytes+1))
		name := part.FileName()
		part.Close()
		if err != nil {
			writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "ファイルサイズが上限（1MB）を超えています")
			return
		}
		text, err := diagram.ParseUpload(name, data)
		if err != nil {
			if diagram.IsInvalid(err) {
				writeError(w, r, http.StatusBadRequest, "invalid_upload", err.Error())
			} else {
				s.internalError(w, r, err)
			}
			return
		}
		s.saveDiagram(w, r, store.Diagram{ProjectID: id, Origin: store.DiagramOriginUpload, Mermaid: text})
		return
	}
}

// saveDiagram は構成図を保存して返す。監査ログには入手元だけを残し、図の中身やパスは残さない。
// 図の中の認証情報らしい値は、保存する前に伏せる（Issue #179）。伏せたあとも図として読めるかを確かめ直す。
// 画像から作った図でなければ、前の図の元の画像を消す（Issue #70）。
func (s *Server) saveDiagram(w http.ResponseWriter, r *http.Request, d store.Diagram) {
	text, err := diagram.Normalize(diagram.Mask(d.Mermaid))
	if err != nil {
		if diagram.IsInvalid(err) {
			writeError(w, r, http.StatusBadRequest, "invalid_upload", err.Error())
		} else {
			s.internalError(w, r, err)
		}
		return
	}
	d.Mermaid = text
	saved, err := s.Store.SaveDiagram(r.Context(), d)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if !saved.HasImage {
		if err := s.WS.RemoveDiagramImage(d.ProjectID); err != nil {
			s.Log.Error("remove diagram image", "requestId", requestIDFrom(r.Context()), "projectId", d.ProjectID, "err", err)
		}
	}
	s.audit(r, "diagram.save", "project", d.ProjectID, "origin="+saved.Origin)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) deleteDiagram(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteDiagram(r.Context(), id); s.storeError(w, r, err) {
		return
	}
	if err := s.WS.RemoveDiagramImage(id); err != nil {
		s.Log.Error("remove diagram image", "requestId", requestIDFrom(r.Context()), "projectId", id, "err", err)
	}
	s.audit(r, "diagram.delete", "project", id, "")
	w.WriteHeader(http.StatusNoContent)
}

// downloadDiagram は構成図を Markdown（Mermaid のコードブロック）で返す。
// リポジトリへの反映は、利用者がこのファイルを自分でコミットして行う。アプリはコミットも push もしない。
// ファイル名はサーバーが決め、利用者やリポジトリの文字列を含めない。
func (s *Server) downloadDiagram(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDiagram(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	body := diagram.Document(d.Mermaid, diagramOriginLabels[d.Origin], d.SourcePath, diagram.NoteFor(d.Origin, d.Inferred), d.UpdatedAt)
	s.audit(r, "diagram.export", "project", id, "")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vulnora-diagram-p%d.md"`, id))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// uploadDiagramImage は multipart の "file" で構成図の画像（PNG、JPEG）を受け取り、
// 画像を読むモデルで読み取って、構成図の下書きを作る（Issue #70）。読み取りが終わるまで応答を返さない（数十秒〜数分）。
// 画像は読み直して PNG で書き出したもの（付加情報を消したもの）だけを保存する。
func (s *Server) uploadDiagramImage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	// multipart の区切りやヘッダーの分だけ余裕を持たせる。
	r.Body = http.MaxBytesReader(w, r.Body, diagram.MaxImageUploadBytes+64<<10)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "multipart/form-data で送ってください")
		return
	}
	var data []byte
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
		data, err = io.ReadAll(io.LimitReader(part, diagram.MaxImageUploadBytes+1))
		part.Close()
		if err != nil {
			writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "画像のファイルサイズが上限（10MB）を超えています")
			return
		}
		break
	}
	img, err := diagram.PrepareImage(data)
	if err != nil {
		if diagram.IsInvalid(err) {
			writeError(w, r, http.StatusBadRequest, "invalid_upload", err.Error())
		} else {
			s.internalError(w, r, err)
		}
		return
	}
	mermaid, model, err := s.Analyzer.ReadDiagramImage(r.Context(), img)
	if err != nil {
		var pe *ai.ProviderError
		switch {
		case r.Context().Err() != nil:
			// 利用者が画面で読み取りを中止した（要求を取り消した。Issue #140）。応答は誰も受け取らない。
			s.Log.Info("diagram image reading canceled", "requestId", requestIDFrom(r.Context()), "projectId", id)
		case errors.Is(err, ai.ErrVisionBusy):
			writeError(w, r, http.StatusConflict, "vision_busy", err.Error())
		case errors.As(err, &pe):
			writeError(w, r, http.StatusBadGateway, "ai_unavailable", pe.Msg)
		case diagram.IsInvalid(err):
			writeError(w, r, http.StatusUnprocessableEntity, "nothing_read", err.Error())
		default:
			s.internalError(w, r, err)
		}
		return
	}
	if err := s.WS.WriteDiagramImage(id, img); err != nil {
		s.internalError(w, r, err)
		return
	}
	// ラベルは組み立てるときに伏せてあるが、ラベルをまたぐ秘密鍵のブロックなども伏せるよう、ほかの入手元と同じく図の全体にもかける（Issue #179）。
	saved, err := s.Store.SaveDiagram(r.Context(), store.Diagram{
		ProjectID: id, Origin: store.DiagramOriginImage, Mermaid: diagram.Mask(mermaid), Inferred: true, HasImage: true, Model: model,
	})
	if err != nil {
		_ = s.WS.RemoveDiagramImage(id)
		s.internalError(w, r, err)
		return
	}
	s.audit(r, "diagram.save", "project", id, "origin="+saved.Origin)
	writeJSON(w, http.StatusOK, saved)
}

// getDiagramImage は構成図の元の画像を返す（Issue #70）。保存しているのはアプリが書き出し直した PNG だけ。
// 形式とファイル名はサーバーが決める。
func (s *Server) getDiagramImage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDiagram(r.Context(), id)
	if s.storeError(w, r, err) {
		return
	}
	if !d.HasImage {
		writeError(w, r, http.StatusNotFound, "not_found", "この構成図には元の画像がありません")
		return
	}
	// パスは数値のプロジェクト ID からサーバーが組み立てる。利用者の文字列は入らない。
	body, err := os.ReadFile(s.WS.DiagramImagePath(id))
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, r, http.StatusNotFound, "not_found", "元の画像が見つかりません")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="vulnora-diagram-p%d.png"`, id))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	// アプリが PNG に書き出し直した画像を、image/png と nosniff で返す。HTML としては解釈されない。
	_, _ = w.Write(body)
}
