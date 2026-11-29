package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/KenzoKasahara/vulnora/backend/internal/ai"
	"github.com/KenzoKasahara/vulnora/backend/internal/document"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 文書（仕様書など）の登録の API（Issue #60）。受け付けるのはテキスト（.md、.txt）だけで、本文は DB に持つ。
// 「AI 解析に使う」を付けた文書は、検出結果に関係する箇所だけを AI 解析に渡す（Issue #63。選び方は internal/ai/docs.go）。
func (s *Server) routesDocuments(api *router) {
	api.handle("GET /api/projects/{id}/documents", store.RoleViewer, s.listDocuments)
	api.handle("POST /api/projects/{id}/documents", store.RoleMember, s.createDocument)
	api.handle("GET /api/projects/{id}/documents/{documentId}", store.RoleViewer, s.getDocument)
	api.handle("PUT /api/projects/{id}/documents/{documentId}", store.RoleMember, s.updateDocument)
	api.handle("DELETE /api/projects/{id}/documents/{documentId}", store.RoleMember, s.deleteDocument)
}

func (s *Server) listDocuments(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	offset, limit, ok := paging(w, r)
	if !ok {
		return
	}
	items, total, err := s.Store.ListDocuments(r.Context(), id, offset, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeList(w, items, total, offset, limit)
}

// createDocument は multipart の "file" で文書を1つ受け取る。
// ファイルそのものは保存せず、検証した本文を、シークレットらしい値を伏せてから DB に持つ
// （シークレットの生値を DB に入れない。要件定義書 v3「ログのマスキング」）。
func (s *Server) createDocument(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	// multipart の区切りやヘッダーの分だけ余裕を持たせる。
	r.Body = http.MaxBytesReader(w, r.Body, document.MaxUploadBytes+64<<10)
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
		data, err := io.ReadAll(io.LimitReader(part, document.MaxUploadBytes+1))
		name := part.FileName()
		part.Close()
		if err != nil {
			writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "ファイルサイズが上限（1MB）を超えています")
			return
		}
		parsed, err := document.Parse(name, data)
		if err != nil {
			if document.IsInvalid(err) {
				writeError(w, r, http.StatusBadRequest, "invalid_upload", err.Error())
			} else {
				s.internalError(w, r, err)
			}
			return
		}
		// 閉じていない秘密鍵のブロックも伏せるため、行ごとに見る MaskDocument を使う（Issue #169）。
		body := ai.MaskDocument(parsed.Body)
		sum := sha256.Sum256([]byte(body))
		d, err := s.Store.CreateDocument(r.Context(), store.Document{
			ProjectID: id, Name: parsed.Name, Format: parsed.Format, Body: body, Masked: body != parsed.Body,
			SizeBytes: int64(len(body)), SHA256: hex.EncodeToString(sum[:]),
		})
		switch {
		case errors.Is(err, store.ErrDocumentExists):
			writeError(w, r, http.StatusConflict, "document_exists", err.Error())
			return
		case errors.Is(err, store.ErrTooManyDocuments):
			writeError(w, r, http.StatusConflict, "too_many_documents", err.Error())
			return
		case err != nil:
			s.internalError(w, r, err)
			return
		}
		// 監査ログにはファイル名も本文も残さない（顧客の情報を含みうるため）。
		s.audit(r, "document.create", "document", d.ID, "project="+strconv.FormatInt(id, 10)+" format="+d.Format)
		writeJSON(w, http.StatusCreated, d)
		return
	}
}

// documentID はパスの documentId を読む。
func documentID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("documentId"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "文書の ID が不正です")
		return 0, false
	}
	return id, true
}

// getDocument は文書を本文つきで返す。本文は JSON の文字列として返し、画面はテキストのまま表示する。
func (s *Server) getDocument(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	docID, ok := documentID(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDocument(r.Context(), id, docID)
	if s.storeError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// documentReq は文書の変更で受け取る項目。いまは AI 解析に使うかだけ。
type documentReq struct {
	UseForAI *bool `json:"useForAI"`
}

// updateDocument は、文書を AI 解析に使うかを切り替える（Issue #63）。本文を含めずに返す。
func (s *Server) updateDocument(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	docID, ok := documentID(w, r)
	if !ok {
		return
	}
	var req documentReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.UseForAI == nil {
		writeError(w, r, http.StatusBadRequest, "invalid_input", "useForAI を true か false で指定してください")
		return
	}
	if err := s.Store.SetDocumentUseForAI(r.Context(), id, docID, *req.UseForAI); s.storeError(w, r, err) {
		return
	}
	d, err := s.Store.GetDocument(r.Context(), id, docID)
	if s.storeError(w, r, err) {
		return
	}
	d.Body = ""
	s.audit(r, "document.update", "document", docID, "project="+strconv.FormatInt(id, 10)+" use_for_ai="+strconv.FormatBool(*req.UseForAI))
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) deleteDocument(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectID(w, r)
	if !ok {
		return
	}
	docID, ok := documentID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteDocument(r.Context(), id, docID); s.storeError(w, r, err) {
		return
	}
	s.audit(r, "document.delete", "document", docID, "project="+strconv.FormatInt(id, 10))
	w.WriteHeader(http.StatusNoContent)
}
