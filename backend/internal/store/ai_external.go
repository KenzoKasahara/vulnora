package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// 外部 AI への送信の経路（Issue #6。要件定義書 v4「AIへの送信範囲」）。
// ここでは、機密区分と送信レベルの決まりと、送信ログの保存だけを扱う。送る内容の組み立てと送信は ai パッケージが行う。

// 機密区分。C3 がいちばん厳しい。
const (
	ClassC0 = "C0"
	ClassC1 = "C1"
	ClassC2 = "C2"
	ClassC3 = "C3"
)

// 送信レベル。
//   - none: 送信しない
//   - metadata: ルール ID、CVE、パス、パッケージ名、ツールの説明文（IaC はリソース名を含む）など。コードの本文は含めない
//   - snippet: 検出箇所の前後最大 30 行（シークレットを伏せる）
//   - full: ファイル全体と文書（シークレットを伏せる）
const (
	LevelNone     = "none"
	LevelMetadata = "metadata"
	LevelSnippet  = "snippet"
	LevelFull     = "full"
)

var levelRank = map[string]int{LevelNone: 0, LevelMetadata: 1, LevelSnippet: 2, LevelFull: 3}

// classMaxLevel は、機密区分ごとの送信レベルの上限。C3 は none のまま変えられない。
var classMaxLevel = map[string]string{ClassC0: LevelFull, ClassC1: LevelSnippet, ClassC2: LevelSnippet, ClassC3: LevelNone}

// MaxSendLevel は、機密区分 class で許す送信レベルの上限を返す。知らない区分なら none。
func MaxSendLevel(class string) string {
	if l, ok := classMaxLevel[class]; ok {
		return l
	}
	return LevelNone
}

// LevelAllowed は、送信レベル level の内容を、機密区分 class と送信レベル current のプロジェクトから送ってよいなら true を返す。
// 知らない値は送らない側に倒す。none は送らない。
func LevelAllowed(class, current, level string) bool {
	r, ok := levelRank[level]
	if !ok || r == 0 {
		return false
	}
	c, ok := levelRank[current]
	if !ok {
		return false
	}
	return r <= c && r <= levelRank[MaxSendLevel(class)]
}

// ValidateAIPolicy は、機密区分と送信レベルの組を検証し、問題があれば利用者向けの理由を返す。
func ValidateAIPolicy(class, level string) string {
	if _, ok := classMaxLevel[class]; !ok {
		return "機密区分は C0、C1、C2、C3 のどれかにしてください"
	}
	if _, ok := levelRank[level]; !ok {
		return "送信レベルは none、metadata、snippet、full のどれかにしてください"
	}
	if levelRank[level] > levelRank[MaxSendLevel(class)] {
		return "機密区分 " + class + " では、送信レベルは " + MaxSendLevel(class) + " までです"
	}
	return ""
}

// UpdateProjectAIPolicy は、プロジェクトの機密区分と送信レベルを変える。先に ValidateAIPolicy で検証すること。
// 変更後のプロジェクトと、変わった項目の名前を返す。
func (s *Store) UpdateProjectAIPolicy(ctx context.Context, id int64, class, level string) (Project, []string, error) {
	if msg := ValidateAIPolicy(class, level); msg != "" {
		return Project{}, nil, errors.New(msg)
	}
	cur, err := s.GetProject(ctx, id)
	if err != nil {
		return Project{}, nil, err
	}
	var changed []string
	if cur.Classification != class {
		changed = append(changed, "classification")
	}
	if cur.SendLevel != level {
		changed = append(changed, "sendLevel")
	}
	if len(changed) == 0 {
		return cur, nil, nil
	}
	row := s.db.QueryRowContext(ctx, `UPDATE projects SET classification = ?, send_level = ?, updated_at = ? WHERE id = ?
		RETURNING `+projectColumns, class, level, s.ts(), id)
	p, err := s.scanProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, nil, ErrNotFound
	}
	return p, changed, err
}

// HasAnyActiveScan は、どれかのプロジェクトに queued か running のスキャンがあるかを返す。
// スキャンの実行中は外部と通信しない（要件定義書 v4 制約事項）。
func (s *Store) HasAnyActiveScan(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_runs WHERE status IN (?, ?)`, StatusQueued, StatusRunning).Scan(&n)
	return n > 0, err
}

// 送信ログの状態。
const (
	TransmissionPreviewed = "previewed" // プレビューを作った。まだ送っていない
	TransmissionConfirmed = "confirmed" // 利用者が確認した。送信待ち
	TransmissionSent      = "sent"      // 送った（送ろうとした）。応答が失敗でも、内容は外に出た扱いにする
	TransmissionFailed    = "failed"    // 送る前に止めた
)

// Transmission は外部送信1件の記録。送った内容（ペイロード）は持たない。
type Transmission struct {
	ID              int64      `json:"id"`
	ProjectID       int64      `json:"projectId"`
	FindingID       int64      `json:"findingId"`
	AnalysisID      *int64     `json:"analysisId"`
	PromptID        int64      `json:"promptId"`
	UserID          *int64     `json:"userId"`
	Provider        string     `json:"provider"`
	Model           string     `json:"model"`
	Classification  string     `json:"classification"`
	SendLevel       string     `json:"sendLevel"`
	Status          string     `json:"status"`
	PayloadSHA256   string     `json:"payloadSha256"`
	PayloadBytes    int64      `json:"payloadBytes"`
	EstimatedTokens int        `json:"estimatedTokens"`
	InputTokens     int        `json:"inputTokens"`
	OutputTokens    int        `json:"outputTokens"`
	Error           string     `json:"error"`
	ExpiresAt       time.Time  `json:"expiresAt"`
	ConfirmedAt     *time.Time `json:"confirmedAt"`
	SentAt          *time.Time `json:"sentAt"`
	CreatedAt       time.Time  `json:"createdAt"`
}

// NewTransmission は、プレビューを作るときに保存する項目。
type NewTransmission struct {
	ProjectID, FindingID, PromptID, UserID int64
	Provider, Model                        string
	Classification, SendLevel              string
	PayloadSHA256                          string
	PayloadBytes                           int64
	EstimatedTokens                        int
	ExpiresAt                              time.Time
}

const transmissionColumns = `id, project_id, finding_id, analysis_id, prompt_id, user_id, provider, model, classification, send_level, status,
	payload_sha256, payload_bytes, estimated_tokens, input_tokens, output_tokens, error, expires_at, confirmed_at, sent_at, created_at`

func scanTransmission(sc interface{ Scan(...any) error }) (Transmission, error) {
	var t Transmission
	var analysisID, userID sql.NullInt64
	var expires, created string
	var confirmed, sent sql.NullString
	if err := sc.Scan(&t.ID, &t.ProjectID, &t.FindingID, &analysisID, &t.PromptID, &userID, &t.Provider, &t.Model, &t.Classification, &t.SendLevel, &t.Status,
		&t.PayloadSHA256, &t.PayloadBytes, &t.EstimatedTokens, &t.InputTokens, &t.OutputTokens, &t.Error, &expires, &confirmed, &sent, &created); err != nil {
		return Transmission{}, err
	}
	if analysisID.Valid {
		t.AnalysisID = &analysisID.Int64
	}
	if userID.Valid {
		t.UserID = &userID.Int64
	}
	t.ExpiresAt, t.CreatedAt = mustTime(expires), mustTime(created)
	t.ConfirmedAt, t.SentAt = parseTime(confirmed), parseTime(sent)
	return t, nil
}

// CreateTransmission は、プレビューを作った記録を previewed で残す。
// ProjectID が検出結果のプロジェクトと違えば ErrProjectMismatch、検出結果が無ければ ErrNotFound で、何も保存しない（Issue #321）。
// 送信ログの project_id は、確認のとき（ConfirmExternal）に ai_analyses へ写る。
func (s *Store) CreateTransmission(ctx context.Context, in NewTransmission) (Transmission, error) {
	var findingProject int64
	err := s.db.QueryRowContext(ctx, `SELECT project_id FROM findings WHERE id = ?`, in.FindingID).Scan(&findingProject)
	if errors.Is(err, sql.ErrNoRows) {
		return Transmission{}, ErrNotFound
	}
	if err != nil {
		return Transmission{}, err
	}
	if findingProject != in.ProjectID {
		return Transmission{}, ErrProjectMismatch
	}
	now := s.ts()
	row := s.db.QueryRowContext(ctx, `INSERT INTO ai_transmissions (project_id, finding_id, prompt_id, user_id, provider, model, classification, send_level, status,
		payload_sha256, payload_bytes, estimated_tokens, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING `+transmissionColumns,
		in.ProjectID, in.FindingID, in.PromptID, in.UserID, in.Provider, in.Model, in.Classification, in.SendLevel, TransmissionPreviewed,
		in.PayloadSHA256, in.PayloadBytes, in.EstimatedTokens, in.ExpiresAt.UTC().Format(time.RFC3339Nano), now, now)
	return scanTransmission(row)
}

// GetTransmission は送信ログを1件返す。
func (s *Store) GetTransmission(ctx context.Context, id int64) (Transmission, error) {
	t, err := scanTransmission(s.db.QueryRowContext(ctx, `SELECT `+transmissionColumns+` FROM ai_transmissions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Transmission{}, ErrNotFound
	}
	return t, err
}

// GetTransmissionByAnalysis は、解析 analysisID のために確認した送信ログを返す。
func (s *Store) GetTransmissionByAnalysis(ctx context.Context, analysisID int64) (Transmission, error) {
	t, err := scanTransmission(s.db.QueryRowContext(ctx, `SELECT `+transmissionColumns+` FROM ai_transmissions WHERE analysis_id = ?`, analysisID))
	if errors.Is(err, sql.ErrNoRows) {
		return Transmission{}, ErrNotFound
	}
	return t, err
}

// ListTransmissions は、プロジェクトの送信ログを新しい順に返す。
func (s *Store) ListTransmissions(ctx context.Context, projectID int64, offset, limit int) ([]Transmission, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_transmissions WHERE project_id = ?`, projectID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+transmissionColumns+` FROM ai_transmissions WHERE project_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`,
		projectID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Transmission{}
	for rows.Next() {
		t, err := scanTransmission(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// ErrTransmissionState は、送信ログが確認できる状態にないことを表す（確認済み、期限切れなど）。
var ErrTransmissionState = errors.New("このプレビューは確認できません。もう一度プレビューを作ってください")

// ConfirmTransmission は、プレビュー id を確認済みにし、その内容を送る解析を queued で登録する。解析の ID を返す。
// previewed で期限内のものだけを確認できる。同じ検出結果の解析が待機中か実行中なら ErrAnalysisActive。
func (s *Store) ConfirmTransmission(ctx context.Context, id int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	t, err := scanTransmission(tx.QueryRowContext(ctx, `SELECT `+transmissionColumns+` FROM ai_transmissions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if t.Status != TransmissionPreviewed || !s.now().Before(t.ExpiresAt) {
		return 0, ErrTransmissionState
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_analyses WHERE finding_id = ? AND status IN (?, ?)`,
		t.FindingID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return 0, err
	}
	if active > 0 {
		return 0, ErrAnalysisActive
	}
	now := s.ts()
	var analysisID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO ai_analyses (finding_id, project_id, prompt_id, provider, model, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id`, t.FindingID, t.ProjectID, t.PromptID, t.Provider, t.Model, StatusQueued, now, now).Scan(&analysisID); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE ai_transmissions SET status = ?, analysis_id = ?, confirmed_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
		TransmissionConfirmed, analysisID, now, now, id, TransmissionPreviewed)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return 0, ErrTransmissionState
	}
	return analysisID, tx.Commit()
}

// MarkTransmissionSent は、送信ログを sent にする。外部 API を呼ぶ直前に呼ぶ（呼んだ時点で内容は外に出た扱いにする）。
func (s *Store) MarkTransmissionSent(ctx context.Context, id int64) error {
	now := s.ts()
	res, err := s.db.ExecContext(ctx, `UPDATE ai_transmissions SET status = ?, sent_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
		TransmissionSent, now, now, id, TransmissionConfirmed)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrTransmissionState
	}
	return nil
}

// FailTransmission は、送る前に止めた送信ログを failed にする。msg に送る内容や顧客コードを入れないこと。
func (s *Store) FailTransmission(ctx context.Context, id int64, msg string) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `UPDATE ai_transmissions SET status = ?, error = ?, updated_at = ? WHERE id = ? AND status IN (?, ?)`,
		TransmissionFailed, msg, now, id, TransmissionPreviewed, TransmissionConfirmed)
	return err
}

// FinishTransmission は、送ったあとの結果（トークン数と、失敗したならその理由）を残す。
func (s *Store) FinishTransmission(ctx context.Context, id int64, inputTokens, outputTokens int, msg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE ai_transmissions SET input_tokens = ?, output_tokens = ?, error = ?, updated_at = ? WHERE id = ?`,
		inputTokens, outputTokens, msg, s.ts(), id)
	return err
}

// ExternalUsage は外部 AI の使用量（Issue #7）。
type ExternalUsage struct {
	// Requests は、since 以降に送った（送ろうとした）回数。応答が失敗でも数える。
	Requests int `json:"requests"`
	// Pending は、確認済みで送信待ちの数。上限の判定では、送ったものと同じく数える。
	Pending      int `json:"pending"`
	InputTokens  int `json:"inputTokens"`
	OutputTokens int `json:"outputTokens"`
}

// ExternalUsageSince は、since 以降の外部 AI の使用量を返す。since は秒より細かい部分を切り捨てて比べる。
// ①②ではプロバイダの API キーはサーバーに1つなので、組織や利用者で分けずに数える（API キーを持つ単位。Issue #7）。
func (s *Store) ExternalUsageSince(ctx context.Context, since time.Time) (ExternalUsage, error) {
	var u ExternalUsage
	// 時刻は RFC3339Nano の文字列で持っている。秒までの接頭辞と比べると、文字列の大小と時刻の前後が一致する。
	from := since.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0)
		FROM ai_transmissions WHERE sent_at IS NOT NULL AND sent_at >= ?`, from).Scan(&u.Requests, &u.InputTokens, &u.OutputTokens); err != nil {
		return u, err
	}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_transmissions WHERE status = ?`, TransmissionConfirmed).Scan(&u.Pending)
	return u, err
}
