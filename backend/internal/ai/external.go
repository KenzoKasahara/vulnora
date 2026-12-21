package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// 外部 AI への送信の経路（Issue #6。要件定義書 v4「AIへの送信範囲」）。
//
// 外部の AI への送信は、すべてここを通す。ここを通らずに外部 API を呼ぶコードを書かない。
//
//  1. プレビュー（PreviewExternal）: 外部送信が有効か、プロジェクトの機密区分と送信レベル、スキャンの実行中でないかを確かめ、
//     送信レベルの範囲で送る内容を組み立てる（シークレットは伏せる）。内容をデータ保存先に保存し、送信ログを previewed で残す。
//  2. 確認（ConfirmExternal）: プレビューを作った本人が、期限内に確認する。設定が変わっていないかを確かめ直し、解析を登録する。
//  3. 送信（executeExternal、ワーカー）: 送る直前にもう一度確かめ、保存した内容をそのまま（SHA-256 を確かめてから）送る。
//
// 3つのどの段階でも、呼び出しの上限（1回あたりの最大トークン数、1日の最大リクエスト数。limits.go、Issue #7）を確かめる。
//
// 送るのは、プレビューで見せて保存した内容だけで、送る時点で組み立て直さない。

// settingExternalEnabled は外部送信の有効・無効（DB の settings）。無ければ無効。変えられるのは管理者だけ。
const settingExternalEnabled = "ai.external.enabled"

// プレビューの期限と、送る内容の大きさの上限。
const (
	previewTTL      = 15 * time.Minute
	maxPayloadBytes = 256 << 10
)

// 外部送信のエラー。利用者に見せてよい理由を持つ。
var (
	ErrExternalDisabled      = errors.New("外部 AI への送信は無効です。管理者が設定で有効にしてください")
	ErrExternalNotConfigured = errors.New("外部 AI のプロバイダが設定されていません")
	ErrSendLevelNone         = errors.New("このプロジェクトは外部 AI に送信できません（送信レベルが none）。管理者がプロジェクトの機密区分と送信レベルを決めてください")
	ErrScanActive            = errors.New("スキャンの実行中は外部 AI に送信できません。スキャンが終わってからやり直してください")
	ErrPayloadTooLarge       = errors.New("送る内容が大きすぎます（256KB まで）。送信レベルを下げてください")
	ErrNotPreviewOwner       = errors.New("このプレビューは、作った利用者だけが確認できます")
	ErrPolicyChanged         = errors.New("プレビューを作ったあとで、送信の設定（有効・無効、機密区分、送信レベル、プロバイダ、モデル）が変わりました。もう一度プレビューを作ってください")
	ErrPayloadChanged        = errors.New("保存した送信内容を確かめられません。もう一度プレビューを作ってください")
)

// IsExternalError は、err が利用者に見せてよい外部送信のエラーなら true を返す。
func IsExternalError(err error) bool {
	for _, e := range []error{ErrExternalDisabled, ErrExternalNotConfigured, ErrSendLevelNone, ErrScanActive, ErrPayloadTooLarge,
		ErrNotPreviewOwner, ErrPolicyChanged, ErrPayloadChanged, ErrRequestLimit, ErrTokenLimit, ErrAPIKeyMissing, ErrAPIKeyInvalid} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// ExternalSettings は外部送信の設定。API キーの値は含めない。
type ExternalSettings struct {
	// Enabled は外部送信の有効・無効。既定は無効。
	Enabled bool `json:"enabled"`
	// Configured は、プロバイダとモデルが設定済みなら true。
	Configured bool   `json:"configured"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	// Providers は選べるプロバイダ。
	Providers []string `json:"providers"`
	// APIKeySaved は、いまのプロバイダの API キーが保存されていれば true（Issue #101）。
	// 保存されていなければ、送るときに入力する（資格情報ストアが使えない環境など）。
	APIKeySaved bool `json:"apiKeySaved"`
	// APIKeyStore は API キーの保存先（Issue #445）。keyring（OS の資格情報ストア）、sealed（鍵で暗号化して DB）、none（保存先が無い）。
	APIKeyStore string `json:"apiKeyStore"`
	// Limits は呼び出しの上限ときょうの使用量（Issue #7）。
	Limits ExternalLimits `json:"limits"`
}

// ExternalSettings は外部送信の設定を返す。
func (a *Analyzer) ExternalSettings(ctx context.Context) (ExternalSettings, error) {
	s := ExternalSettings{Providers: ExternalProviders, APIKeyStore: a.SecretsKind}
	if s.APIKeyStore == "" {
		s.APIKeyStore = "none"
	}
	enabled, err := a.externalEnabled(ctx)
	if err != nil {
		return s, err
	}
	s.Enabled = enabled
	if s.Limits, err = a.ExternalLimits(ctx); err != nil {
		return s, err
	}
	name, model, err := a.externalConfig(ctx)
	switch {
	case errors.Is(err, ErrExternalNotConfigured):
	case err != nil:
		return s, err
	default:
		s.Configured, s.Provider, s.Model = true, name, model
		s.APIKeySaved = a.savedAPIKey(name) != ""
	}
	return s, nil
}

// SetExternalEnabled は外部送信の有効・無効を保存する。
func (a *Analyzer) SetExternalEnabled(ctx context.Context, enabled bool) error {
	v := "false"
	if enabled {
		v = "true"
	}
	return a.Store.SetSettings(ctx, map[string]string{settingExternalEnabled: v})
}

func (a *Analyzer) externalEnabled(ctx context.Context) (bool, error) {
	v, _, err := a.Store.GetSetting(ctx, settingExternalEnabled)
	return v == "true", err
}

// checkSendable は、いまプロジェクト projectID から送信レベル level の内容を外部に送ってよいかを確かめる。
// level が空なら、プロジェクトの送信レベルを使う。送ってよいときはプロジェクトを返す。
func (a *Analyzer) checkSendable(ctx context.Context, projectID int64, level string) (store.Project, error) {
	enabled, err := a.externalEnabled(ctx)
	if err != nil {
		return store.Project{}, err
	}
	if !enabled {
		return store.Project{}, ErrExternalDisabled
	}
	p, err := a.Store.GetProject(ctx, projectID)
	if err != nil {
		return store.Project{}, err
	}
	if level == "" {
		level = p.SendLevel
	}
	if !store.LevelAllowed(p.Classification, p.SendLevel, level) {
		if p.SendLevel == store.LevelNone || store.MaxSendLevel(p.Classification) == store.LevelNone || level == p.SendLevel {
			return store.Project{}, ErrSendLevelNone
		}
		return store.Project{}, ErrPolicyChanged
	}
	active, err := a.Store.HasAnyActiveScan(ctx)
	if err != nil {
		return store.Project{}, err
	}
	if active {
		return store.Project{}, ErrScanActive
	}
	return p, nil
}

// payload は外部 AI に送る内容。データ保存先にこの形の JSON で保存し、送るときにそのまま使う。
type payload struct {
	System string `json:"system"`
	User   string `json:"user"`
	// Code は User に入れたコード（根拠の行が実在するかの確認に使う）。送るのは User だけ。
	Code         *Snippet            `json:"code,omitempty"`
	DocumentRefs []store.DocumentRef `json:"documentRefs,omitempty"`
}

// Preview は、外部送信のプレビュー。利用者は System と User を見て、送るかを決める。
type Preview struct {
	Transmission store.Transmission `json:"transmission"`
	System       string             `json:"system"`
	User         string             `json:"user"`
}

// buildPayload は、送信レベル level の範囲で、検出結果 f について送る内容を組み立てる。文字列はすべてマスクしてから入れる。
//   - metadata: 検出結果の項目だけ（コードと文書は入れない）
//   - snippet: 検出箇所の前後最大 30 行
//   - full: ファイル全体と、「AI 解析に使う」文書の関係する箇所
func (a *Analyzer) buildPayload(ctx context.Context, level string, f store.Finding, system string) (payload, error) {
	var code *Snippet
	var docs []docInput
	var refs []store.DocumentRef
	switch level {
	case store.LevelMetadata:
	case store.LevelSnippet, store.LevelFull:
		secrets, err := a.Store.SecretLines(ctx, f.ScanRunID, f.FilePath)
		if err != nil {
			return payload{}, err
		}
		read := readSnippet
		if level == store.LevelFull {
			read = readWholeFile
		}
		code, err = read(a.WS.SourceDir(f.ProjectID), f, secrets)
		if err != nil {
			code = nil
			if !errors.Is(err, errNoSnippet) {
				return payload{}, err
			}
		}
		if level == store.LevelFull {
			all, err := a.Store.DocumentsForAI(ctx, f.ProjectID)
			if err != nil {
				return payload{}, err
			}
			docs, refs = selectDocuments(f, code, all)
		}
	default:
		return payload{}, ErrSendLevelNone
	}
	user, err := buildUserMessage(f, code, docs)
	if err != nil {
		return payload{}, err
	}
	return payload{System: system, User: user, Code: code, DocumentRefs: refs}, nil
}

// PreviewExternal は、検出結果 findingID を外部 AI に送る内容を組み立てて保存し、プレビューを返す。まだ送らない。
func (a *Analyzer) PreviewExternal(ctx context.Context, findingID, userID int64) (Preview, error) {
	f, err := a.Store.GetFinding(ctx, findingID)
	if err != nil {
		return Preview{}, err
	}
	p, err := a.checkSendable(ctx, f.ProjectID, "")
	if err != nil {
		return Preview{}, err
	}
	name, model, err := a.externalConfig(ctx)
	if err != nil {
		return Preview{}, err
	}
	prompt, err := a.Store.LatestPrompt(ctx, PromptFindingAnalysis)
	if err != nil {
		return Preview{}, err
	}
	pl, err := a.buildPayload(ctx, p.SendLevel, f, prompt.SystemText)
	if err != nil {
		return Preview{}, err
	}
	b, err := json.Marshal(pl)
	if err != nil {
		return Preview{}, err
	}
	if len(b) > maxPayloadBytes {
		return Preview{}, ErrPayloadTooLarge
	}
	// 上限（Issue #7）に収まらないものは、プレビューも作らない。
	estimated := estimateTokens(pl.System) + estimateTokens(pl.User)
	if _, err := a.checkLimits(ctx, estimated, true); err != nil {
		return Preview{}, err
	}
	sum := sha256.Sum256(b)
	t, err := a.Store.CreateTransmission(ctx, store.NewTransmission{
		ProjectID: f.ProjectID, FindingID: f.ID, PromptID: prompt.ID, UserID: userID,
		Provider: name, Model: model, Classification: p.Classification, SendLevel: p.SendLevel,
		PayloadSHA256: hex.EncodeToString(sum[:]), PayloadBytes: int64(len(b)),
		EstimatedTokens: estimated,
		ExpiresAt:       time.Now().Add(previewTTL),
	})
	if err != nil {
		return Preview{}, err
	}
	if err := a.WS.WriteTransmission(f.ProjectID, t.ID, b); err != nil {
		if ferr := a.Store.FailTransmission(ctx, t.ID, "送信内容を保存できませんでした"); ferr != nil {
			a.Log.Error("fail transmission", "transmissionId", t.ID, "err", ferr)
		}
		return Preview{}, err
	}
	return Preview{Transmission: t, System: pl.System, User: pl.User}, nil
}

// recheck は、プレビュー t を作ったあとで、送信の設定が変わっていないかを確かめる。
func (a *Analyzer) recheck(ctx context.Context, t store.Transmission) error {
	if _, err := a.checkSendable(ctx, t.ProjectID, t.SendLevel); err != nil {
		return err
	}
	name, model, err := a.externalConfig(ctx)
	if errors.Is(err, ErrExternalNotConfigured) {
		return ErrPolicyChanged
	}
	if err != nil {
		return err
	}
	if name != t.Provider || model != t.Model {
		return ErrPolicyChanged
	}
	return nil
}

// loadPayload は、保存した送る内容を読み、プレビューのときの SHA-256 と同じかを確かめる。
func (a *Analyzer) loadPayload(t store.Transmission) (payload, error) {
	b, err := a.WS.ReadTransmission(t.ProjectID, t.ID)
	if err != nil {
		return payload{}, ErrPayloadChanged
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != t.PayloadSHA256 || int64(len(b)) != t.PayloadBytes {
		return payload{}, ErrPayloadChanged
	}
	var pl payload
	if err := json.Unmarshal(b, &pl); err != nil {
		return payload{}, ErrPayloadChanged
	}
	return pl, nil
}

// ConfirmExternal は、プレビュー transmissionID を確認し、その内容を送る解析を登録する。解析の ID を返す。
// 確認できるのは、プレビューを作った本人が、検出結果 findingID の画面から、期限内に行ったときだけ。
// apiKey は、API キーを保存していないときに利用者が入力したもの。保存せず、送るまでメモリにだけ置く（Issue #101）。
func (a *Analyzer) ConfirmExternal(ctx context.Context, findingID, transmissionID, userID int64, apiKey string) (int64, error) {
	t, err := a.Store.GetTransmission(ctx, transmissionID)
	if err != nil {
		return 0, err
	}
	if t.FindingID != findingID {
		return 0, store.ErrNotFound
	}
	if t.UserID == nil || *t.UserID != userID {
		return 0, ErrNotPreviewOwner
	}
	if t.Status != store.TransmissionPreviewed {
		return 0, store.ErrTransmissionState
	}
	if err := a.recheck(ctx, t); err != nil {
		// スキャンの実行中は、終わってから確認し直せるように、プレビューを残す。
		if !errors.Is(err, ErrScanActive) && IsExternalError(err) {
			a.failTransmission(ctx, t.ID, err.Error())
		}
		return 0, err
	}
	// 回数の上限は、送信待ちのものも数える。上限に達していても、上限を上げれば確認し直せるようにプレビューを残す。
	if _, err := a.checkLimits(ctx, t.EstimatedTokens, true); err != nil {
		return 0, err
	}
	// API キーが無ければ、入力してもらえば確認し直せるように、プレビューを残す。
	if apiKey != "" {
		if ValidateAPIKey(apiKey) != "" {
			return 0, ErrAPIKeyInvalid
		}
	} else if a.savedAPIKey(t.Provider) == "" {
		return 0, ErrAPIKeyMissing
	}
	if _, err := a.loadPayload(t); err != nil {
		a.failTransmission(ctx, t.ID, err.Error())
		return 0, err
	}
	// ワーカーが先に動いても使えるように、確認の前に置く。
	if apiKey != "" {
		a.putOneTimeKey(t.ID, apiKey)
	}
	id, err := a.Store.ConfirmTransmission(ctx, t.ID)
	if err != nil {
		a.takeOneTimeKey(t.ID)
		return 0, err
	}
	a.notify()
	return id, nil
}

func (a *Analyzer) failTransmission(ctx context.Context, id int64, msg string) {
	if err := a.Store.FailTransmission(ctx, id, msg); err != nil {
		a.Log.Error("fail transmission", "transmissionId", id, "err", err)
	}
}

// executeExternal は、確認済みの外部送信の解析 id を実行する。送る直前にもう一度確かめ、保存した内容をそのまま送る。
// jctx は利用者が中止すると終わる（Issue #140）。送る前に中止されたら送らない。送ったあとなら応答を待たずに打ち切り、
// 送信ログは sent のまま残す（内容は外に出た扱い）。
func (a *Analyzer) executeExternal(ctx, jctx context.Context, id int64) {
	log := a.Log.With("analysisId", id)
	t, err := a.Store.GetTransmissionByAnalysis(ctx, id)
	if err != nil {
		log.Error("load transmission", "err", err)
		if ferr := a.Store.FailAnalysis(ctx, id, "送信ログが見つかりません", 0, 0); ferr != nil {
			log.Error("fail analysis", "err", ferr)
		}
		return
	}
	log = log.With("transmissionId", t.ID)
	// 送るときに入力した API キー（メモリにだけ置いた）は、最初に取り出して消す。
	// あとの確かめで止まっても、メモリに残さない（Issue #366）。
	oneTimeKey := a.takeOneTimeKey(t.ID)
	fail := func(msg string, res Response) {
		if err := a.Store.FailAnalysis(ctx, id, msg, res.InputTokens, res.OutputTokens); err != nil {
			log.Error("fail analysis", "err", err)
		}
		log.Warn("external analysis failed", "reason", msg)
	}
	if err := a.Store.StartAnalysis(ctx, id, t.PromptID, t.Model); err != nil {
		if errors.Is(err, store.ErrNotQueued) {
			// 送る前に中止された。送信ログは中止のときに failed にしてある。
			log.Info("external analysis canceled before send")
			return
		}
		log.Error("start analysis", "err", err)
		return
	}
	stop := func(err error) {
		msg := "外部 AI への送信を止めました"
		if IsExternalError(err) {
			msg = err.Error()
		} else {
			log.Error("external send check", "err", err)
		}
		a.failTransmission(ctx, t.ID, msg)
		fail(msg, Response{})
	}
	if err := a.recheck(ctx, t); err != nil {
		stop(err)
		return
	}
	pl, err := a.loadPayload(t)
	if err != nil {
		stop(err)
		return
	}
	// API キーは、送るときに入力したもの（最初に取り出した）か、保存したもの。
	key := oneTimeKey
	if key == "" {
		key = a.savedAPIKey(t.Provider)
	}
	if key == "" {
		stop(ErrAPIKeyMissing)
		return
	}
	prov := a.newExternal(t.Provider, key)
	if prov == nil {
		stop(ErrPolicyChanged)
		return
	}
	// 上限（Issue #7）。ワーカーは1件ずつ送るので、ここで数えた回数のまま送る。
	maxTokens, err := a.checkLimits(ctx, t.EstimatedTokens, false)
	if err != nil {
		stop(err)
		return
	}
	// 呼んだ時点で内容は外に出た扱いにして、先に記録する。
	// 送る前に中止されていれば、送信ログは failed になっているので、ここで止まる。
	if jctx.Err() != nil {
		log.Info("external analysis canceled before send")
		return
	}
	if err := a.Store.MarkTransmissionSent(ctx, t.ID); err != nil {
		if errors.Is(err, store.ErrTransmissionState) && jctx.Err() != nil {
			log.Info("external analysis canceled before send")
			return
		}
		log.Error("mark sent", "err", err)
		fail("送信ログを記録できないため、送信を止めました", Response{})
		return
	}
	actx := ctx
	if t.UserID != nil {
		actx = store.WithActor(ctx, *t.UserID)
	}
	if err := a.Store.AddAuditLog(actx, "ai.external.send", "finding", t.FindingID,
		fmt.Sprintf("transmission=%d provider=%s model=%s classification=%s level=%s bytes=%d", t.ID, t.Provider, t.Model, t.Classification, t.SendLevel, t.PayloadBytes)); err != nil {
		log.Error("audit log", "err", err)
	}
	log.Info("external analysis started", "findingId", t.FindingID, "provider", t.Provider, "model", t.Model, "level", t.SendLevel, "bytes", t.PayloadBytes)
	res, err := prov.Complete(jctx, Request{
		Model: t.Model, System: pl.System, User: pl.User, MaxTokens: maxTokens,
		Schema: outputSchema, SchemaName: outputSchemaName,
	})
	if ctx.Err() != nil {
		// 終了処理中。再起動時に FailInterruptedAnalyses が failed にする。送信ログは sent のまま残す。
		return
	}
	msg := ""
	canceled := jctx.Err() != nil
	switch {
	case canceled:
		// 送ったあとに中止した。送信ログは sent のまま、理由だけ残す。
		msg = errCanceledAfterSend
	case err != nil:
		var pe *ProviderError
		if errors.As(err, &pe) {
			msg = pe.Msg
		} else {
			log.Error("complete", "err", err)
			msg = "AI の呼び出しに失敗しました"
		}
	}
	if ferr := a.Store.FinishTransmission(ctx, t.ID, res.InputTokens, res.OutputTokens, msg); ferr != nil {
		log.Error("finish transmission", "err", ferr)
	}
	if canceled {
		log.Info("external analysis canceled after send")
		return
	}
	if msg != "" {
		fail(msg, res)
		return
	}
	result, err := parseOutput(res.Text, pl.Code)
	if err != nil {
		// AI の出力は顧客コードを含みうるため、ログにも DB にも残さない。
		fail(err.Error(), res)
		return
	}
	result.InputTokens, result.OutputTokens = res.InputTokens, res.OutputTokens
	result.DocumentRefs = pl.DocumentRefs
	if err := a.Store.FinishAnalysis(ctx, id, result); err != nil {
		if errors.Is(err, store.ErrNotRunning) {
			log.Info("external analysis canceled")
			return
		}
		log.Error("finish analysis", "err", err)
		return
	}
	log.Info("external analysis succeeded", "evidence", len(result.Evidence), "evidenceDropped", result.EvidenceDropped)
}
