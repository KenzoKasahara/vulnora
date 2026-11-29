package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #54: 失敗したツールだけを再実行する API。ワーカーは動かさず、タスクの状態は Store で作る。
func TestRetryScanAPI(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}

	if w := do(t, h, http.MethodPost, "/api/projects", strings.NewReader(`{"name":"p"}`), append([]reqOpt{withJSON()}, auth...)...); w.Code != http.StatusCreated {
		t.Fatalf("create project: %d", w.Code)
	}
	if err := os.MkdirAll(s.WS.UploadSourceDir(1, 1), 0o700); err != nil {
		t.Fatal(err)
	}
	if w := do(t, h, http.MethodPost, "/api/projects/1/scans", nil, auth...); w.Code != http.StatusAccepted {
		t.Fatalf("create scan: %d %s", w.Code, w.Body)
	}
	retry := func(opts ...reqOpt) (int, string) {
		t.Helper()
		w := do(t, h, http.MethodPost, "/api/scans/1/retry", nil, opts...)
		return w.Code, w.Body.String()
	}

	// 待機中のスキャンは再実行できない。
	if code, body := retry(auth...); code != http.StatusConflict || !strings.Contains(body, "scan_active") {
		t.Fatalf("待機中: %d %s", code, body)
	}

	// finishRun は、先頭のタスクを firstStatus に、ほかを成功にして、スキャンを終える。
	finishRun := func(firstStatus, runStatus string) {
		t.Helper()
		run, err := s.Store.GetScanRun(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Store.StartScanRun(ctx, 1); err != nil {
			t.Fatal(err)
		}
		for i, task := range run.Tasks {
			st, msg := store.StatusSucceeded, ""
			if i == 0 && firstStatus == store.StatusFailed {
				st, msg = store.StatusFailed, "終了コード 2"
			}
			if err := s.Store.FinishScanTask(ctx, task.ID, st, nil, 0, msg); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Store.FinishScanRun(ctx, 1, runStatus, ""); err != nil {
			t.Fatal(err)
		}
	}
	finishRun(store.StatusFailed, store.StatusPartial)

	// 認証と Origin の検証は、ほかの状態変更と同じ。
	if code, _ := retry(withOrigin(testOrig)); code != http.StatusUnauthorized {
		t.Fatalf("認証なし: %d", code)
	}
	if code, body := retry(withCookie(testToken)); code != http.StatusForbidden || !strings.Contains(body, "invalid_origin") {
		t.Fatalf("Origin なし: %d %s", code, body)
	}

	// スキャンのあとにソースが変わっていたら断る。
	if err := os.MkdirAll(s.WS.UploadSourceDir(1, 2), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, body := retry(auth...); code != http.StatusConflict || !strings.Contains(body, "source_changed") || !strings.Contains(body, "新しくスキャンしてください") {
		t.Fatalf("ソースの変更: %d %s", code, body)
	}
	if err := os.RemoveAll(s.WS.UploadSourceDir(1, 2)); err != nil {
		t.Fatal(err)
	}

	// 受付。失敗したタスクだけが待機中に戻り、何回目かが増える。
	w := do(t, h, http.MethodPost, "/api/scans/1/retry", nil, auth...)
	var run store.ScanRun
	if err := json.Unmarshal(w.Body.Bytes(), &run); w.Code != http.StatusAccepted || err != nil {
		t.Fatalf("受付: %d %s (%v)", w.Code, w.Body, err)
	}
	if run.Status != store.StatusQueued || run.Tasks[0].Status != store.StatusQueued || run.Tasks[0].Attempt != 2 ||
		run.Tasks[1].Status != store.StatusSucceeded || run.Tasks[1].Attempt != 1 {
		t.Fatalf("受付の後 = %s %+v", run.Status, run.Tasks)
	}
	// 対象のソースの記録は、画面に返さない。
	if strings.Contains(w.Body.String(), "sourceKey") || strings.Contains(w.Body.String(), "SourceKey") {
		t.Fatalf("sourceKey を返している: %s", w.Body)
	}
	if code, body := retry(auth...); code != http.StatusConflict || !strings.Contains(body, "scan_active") {
		t.Fatalf("二重の再実行: %d %s", code, body)
	}

	db := rawDB(t, s)
	var detail string
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(detail) FROM audit_logs WHERE action = 'scan.retry' AND target_id = 1`).Scan(&n, &detail); err != nil || n != 1 || detail != "tools=1" {
		t.Fatalf("audit: n = %d, detail = %q, err = %v", n, detail, err)
	}

	// 失敗したツールが無いスキャンは再実行できない。
	finishRun(store.StatusSucceeded, store.StatusSucceeded)
	if code, body := retry(auth...); code != http.StatusConflict || !strings.Contains(body, "nothing_to_retry") {
		t.Fatalf("成功したスキャン: %d %s", code, body)
	}
	if w := do(t, h, http.MethodPost, "/api/scans/999/retry", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("無いスキャン: %d", w.Code)
	}
	if w := do(t, h, http.MethodPost, "/api/scans/abc/retry", nil, auth...); w.Code != http.StatusBadRequest {
		t.Fatalf("不正な ID: %d", w.Code)
	}
}
