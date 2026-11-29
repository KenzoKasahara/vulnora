// Package cli は、起動中のサーバーの API を呼ぶコマンド（Issue #57）。
//
// スキャンの実行や DB の書き込みはサーバーだけが行い、CLI は API を呼ぶだけにする（DB とワーカーを二重に動かさないため）。
// 接続先は、①はこの PC の 127.0.0.1:{port} だけ、②は設定の公開の URL だけ（Issue #88）。API トークンをほかへ送らないよう、環境変数のプロキシは使わず、リダイレクトにも進まない。
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	requestTimeout = 30 * time.Second
	// reportTimeout は、レポートの取得の上限。PDF は変換に数十秒かかる。
	reportTimeout = 5 * time.Minute
	// uploadTimeout は、フォルダの取り込み（送信と、サーバーでの展開）の上限（Issue #175）。最大 2GB を送る。
	uploadTimeout = 2 * time.Hour
	// responseHeaderTimeout は、要求を送り終えてから応答が来るまでの上限。取り込みでは、送り終えたあとにサーバーが
	// 最大 2GB を展開してから応答する。ほかの要求は、それぞれの上限（requestTimeout など）で先に打ち切る。
	responseHeaderTimeout = 30 * time.Minute
	// maxJSONBytes は、API の応答（JSON）として読む上限。
	maxJSONBytes = 8 << 20
)

// TokenEnv は、API トークンを渡す環境変数の名前。あれば、保存したファイルより先に使う。
const TokenEnv = "VULNORA_API_TOKEN" //nolint:gosec // G101: 環境変数の名前で、トークンの値ではない

// ErrNoToken は API トークンが無いことを表す。
var ErrNoToken = errors.New("API トークンがありません。画面（設定 → API トークン）で発行し、環境変数 " + TokenEnv + " に入れるか、`vulnora set-token` で保存してください")

// Client は起動中のサーバーの API を呼ぶ。
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// ValidToken は、API トークンとして読める形（vln_ と 64 桁の16進数）なら true を返す。
func ValidToken(token string) bool {
	hexPart, ok := strings.CutPrefix(token, "vln_")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// WriteToken は、API トークンを本人だけが読めるファイルに保存する（`vulnora set-token`）。
func WriteToken(path, token string) error {
	return os.WriteFile(path, []byte(token+"\n"), 0o600)
}

// ReadToken は、`vulnora set-token` で保存した API トークンをファイルから読む。
func ReadToken(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: データ保存先の配下の、固定の名前のファイル
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoToken
	}
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", ErrNoToken
	}
	return t, nil
}

// New は 127.0.0.1:{port} のサーバー（①ローカル）を呼ぶ Client を返す。
func New(port int, token string) *Client {
	return NewURL("http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), token)
}

// NewURL は baseURL のサーバーを呼ぶ Client を返す。②セルフホストでは、設定の公開の URL（https）を渡す（Issue #88）。
// baseURL は呼び出し側が設定から決める。利用者の入力をそのまま渡さない。
func NewURL(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		http: &http.Client{
			// Proxy を nil にして、環境変数（HTTP_PROXY など）のプロキシを使わない。
			Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: responseHeaderTimeout},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("リダイレクトには進みません")
			},
		},
	}
}

// APIError はサーバーが返したエラー。
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("サーバーがエラーを返しました（HTTP %d）", e.Status)
}

func (c *Client) do(ctx context.Context, method, path string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	return c.doBody(ctx, method, path, nil, "", timeout)
}

// doBody は本文つきで要求する。contentType が空なら Content-Type を付けない。
func (c *Client) doBody(ctx context.Context, method, path string, body io.Reader, contentType string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	// Cookie ではなく Authorization ヘッダーで認証する。サーバーは、この形の認証に限って Origin の無い状態変更を受け付ける。
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.http.Do(req)
	if err != nil {
		cancel()
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, nil, errors.New("サーバーからの応答がありません（タイムアウト）")
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			var oe *net.OpError
			if errors.As(ue.Err, &oe) && oe.Op == "dial" {
				return nil, nil, fmt.Errorf("サーバーに接続できません（%s）。`vulnora` で起動しているか、設定のポートが合っているか確認してください", c.baseURL)
			}
		}
		return nil, nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		defer cancel()
		defer res.Body.Close()
		return nil, nil, readAPIError(res)
	}
	return res, cancel, nil
}

func readAPIError(res *http.Response) error {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, maxJSONBytes)).Decode(&body)
	return &APIError{Status: res.StatusCode, Code: body.Error.Code, Message: body.Error.Message}
}

func (c *Client) getJSON(ctx context.Context, method, path string, v any) error {
	res, cancel, err := c.do(ctx, method, path, requestTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	defer res.Body.Close()
	if err := json.NewDecoder(io.LimitReader(res.Body, maxJSONBytes)).Decode(v); err != nil {
		return fmt.Errorf("サーバーの応答を読めません: %w", err)
	}
	return nil
}

// Project はプロジェクト。CLI が使う項目だけ。
type Project struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	TargetDate    string `json:"targetDate"`
	TargetOverdue bool   `json:"targetOverdue"`
}

// Task はスキャンの中のツール1つ分。
type Task struct {
	Tool         string `json:"tool"`
	Category     string `json:"category"`
	Status       string `json:"status"`
	FindingCount int    `json:"findingCount"`
	Error        string `json:"error"`
	Attempt      int    `json:"attempt"`
}

// Scan はスキャン。CLI が使う項目だけ。
type Scan struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"projectId"`
	Status    string `json:"status"`
	Error     string `json:"error"`
	Tasks     []Task `json:"tasks"`
	// Scope はスキャンで使った条件（Issue #248）。条件で絞っていなければ nil。
	Scope  *ScanScope `json:"scope"`
	Counts struct {
		P0    int `json:"p0"`
		P1    int `json:"p1"`
		P2    int `json:"p2"`
		P3    int `json:"p3"`
		Total int `json:"total"`
	} `json:"counts"`
}

// ScanScope はスキャンの対象を絞った条件（サーバーの scanscope.Scope と同じ形）。
type ScanScope struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
	Tools   []string `json:"tools"`
}

// スキャンの状態（サーバーの store と同じ値）。
const (
	statusQueued    = "queued"
	statusRunning   = "running"
	statusSucceeded = "succeeded"
	statusPartial   = "partial"
	statusFailed    = "failed"
)

// Active は、スキャンがまだ終わっていないかを返す。
func (s Scan) Active() bool { return s.Status == statusQueued || s.Status == statusRunning }

// Projects はプロジェクトを最大500件返す。総数も返す。
func (c *Client) Projects(ctx context.Context) ([]Project, int, error) {
	var out struct {
		Items []Project `json:"items"`
		Total int       `json:"total"`
	}
	err := c.getJSON(ctx, http.MethodGet, "/api/projects?limit=500", &out)
	return out.Items, out.Total, err
}

// Recheck は、プロジェクトの SBOM と脆弱性 DB の照合だけをやり直す（Issue #76）。
func (c *Client) Recheck(ctx context.Context, projectID int64) (Scan, error) {
	var s Scan
	err := c.getJSON(ctx, http.MethodPost, "/api/projects/"+strconv.FormatInt(projectID, 10)+"/recheck", &s)
	return s, err
}

// UploadCount はプロジェクトのアップロードの数を返す（Issue #247）。
func (c *Client) UploadCount(ctx context.Context, projectID int64) (int, error) {
	var out struct {
		Total int `json:"total"`
	}
	err := c.getJSON(ctx, http.MethodGet, "/api/projects/"+strconv.FormatInt(projectID, 10)+"/uploads?limit=1", &out)
	return out.Total, err
}

// StartScan はプロジェクトのスキャンを始める。
func (c *Client) StartScan(ctx context.Context, projectID int64) (Scan, error) {
	var s Scan
	err := c.getJSON(ctx, http.MethodPost, "/api/projects/"+strconv.FormatInt(projectID, 10)+"/scans", &s)
	return s, err
}

// Scan はスキャンの状態を返す。
func (c *Client) Scan(ctx context.Context, scanID int64) (Scan, error) {
	var s Scan
	err := c.getJSON(ctx, http.MethodGet, "/api/scans/"+strconv.FormatInt(scanID, 10), &s)
	return s, err
}

// Retry は、スキャンの失敗したツールだけをやり直すよう受け付ける（Issue #54）。
func (c *Client) Retry(ctx context.Context, scanID int64) (Scan, error) {
	var s Scan
	err := c.getJSON(ctx, http.MethodPost, "/api/scans/"+strconv.FormatInt(scanID, 10)+"/retry", &s)
	return s, err
}

// Upload はアップロード。CLI が使う項目だけ。
type Upload struct {
	ID           int64  `json:"id"`
	FileCount    int    `json:"fileCount"`
	SkippedCount int    `json:"skippedCount"`
	SizeBytes    int64  `json:"sizeBytes"`
	Kind         string `json:"kind"`
}

// Upload は、write が書いたものを1つのファイル（name）としてプロジェクトに取り込む（Issue #175）。
// 一時ファイルを作らず、write が書くそばから送る。replace なら、取り込みに成功してから古い版を消す（Issue #42）。
// write が失敗したら、その理由を返す。
func (c *Client) Upload(ctx context.Context, projectID int64, name string, replace bool, write func(io.Writer) error) (Upload, error) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	writeErr := make(chan error, 1)
	go func() {
		err := func() error {
			part, err := mw.CreateFormFile("file", name)
			if err != nil {
				return err
			}
			if err := write(part); err != nil {
				return err
			}
			return mw.Close()
		}()
		_ = pw.CloseWithError(err)
		writeErr <- err
	}()

	q := "?replace=" + strconv.FormatBool(replace)
	res, cancel, err := c.doBody(ctx, http.MethodPost, "/api/projects/"+strconv.FormatInt(projectID, 10)+"/uploads"+q, pr, mw.FormDataContentType(), uploadTimeout)
	// サーバーが途中で応答した（断った）ときも、書く側を止めてから終わる。
	_ = pr.CloseWithError(errors.New("送信を終えました"))
	wErr := <-writeErr
	if err != nil {
		// 書く側の失敗（ファイルが途中で変わったなど）が原因なら、そちらを返す。サーバーの応答（APIError）はそのまま返す。
		var apiErr *APIError
		if wErr != nil && !errors.As(err, &apiErr) && !errors.Is(wErr, io.ErrClosedPipe) {
			return Upload{}, wErr
		}
		return Upload{}, err
	}
	defer cancel()
	defer res.Body.Close()
	var u Upload
	if err := json.NewDecoder(io.LimitReader(res.Body, maxJSONBytes)).Decode(&u); err != nil {
		return Upload{}, fmt.Errorf("サーバーの応答を読めません: %w", err)
	}
	return u, nil
}

// Report はスキャンのレポートを w に書く。format は md か pdf。書いたバイト数を返す。
func (c *Client) Report(ctx context.Context, scanID int64, format string, w io.Writer) (int64, error) {
	res, cancel, err := c.do(ctx, http.MethodGet, "/api/scans/"+strconv.FormatInt(scanID, 10)+"/report?format="+url.QueryEscape(format), reportTimeout)
	if err != nil {
		return 0, err
	}
	defer cancel()
	defer res.Body.Close()
	return io.Copy(w, res.Body)
}
