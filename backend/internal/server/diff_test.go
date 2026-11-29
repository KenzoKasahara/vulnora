package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// Issue #28: 差分の件数と、新規だけの一覧。
func TestDiffAPI(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	ctx := context.Background()
	if _, err := s.Store.CreateProject(ctx, store.DefaultOrganizationID, store.ProjectInput{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	tasks := []store.NewTask{{Tool: "semgrep", Category: "sast", Image: "i"}}
	mk := func(run int64, fp string) store.Finding {
		return store.Finding{ScanRunID: run, ProjectID: 1, Tool: "semgrep", Category: "sast", RuleID: fp, Title: "t", Severity: "high", Priority: 1, Fingerprint: fp}
	}
	finish := func(run int64) {
		ts, _ := s.Store.ListScanTasks(ctx, run)
		for _, tk := range ts {
			_ = s.Store.FinishScanTask(ctx, tk.ID, store.StatusSucceeded, nil, 0, "")
		}
		_ = s.Store.FinishScanRun(ctx, run, store.StatusSucceeded, "")
	}
	run1, _ := s.Store.CreateScanRun(ctx, 1, tasks)
	_ = s.Store.InsertFindings(ctx, []store.Finding{mk(run1, "a"), mk(run1, "b")})
	finish(run1)
	run2, _ := s.Store.CreateScanRun(ctx, 1, tasks)
	auth := []reqOpt{withBearer(testToken)}

	diff := func(target string) diffResponse {
		t.Helper()
		w := do(t, h, http.MethodGet, target, nil, auth...)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", target, w.Code, w.Body)
		}
		var d diffResponse
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// 実行中のスキャンとは比べない
	if d := diff("/api/scans/2/diff"); d != (diffResponse{}) {
		t.Fatalf("実行中: %+v", d)
	}
	_ = s.Store.InsertFindings(ctx, []store.Finding{mk(run2, "a"), mk(run2, "c"), mk(run2, "d")})
	finish(run2)

	tests := []struct {
		name   string
		target string
		want   diffResponse
	}{
		{"2回目", "/api/scans/2/diff", diffResponse{PreviousScanID: 1, New: 2, Missing: 1}},
		{"1回目には前回が無い", "/api/scans/1/diff", diffResponse{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if d := diff(tt.target); d != tt.want {
				t.Fatalf("diff = %+v, want %+v", d, tt.want)
			}
		})
	}

	// Issue #248: 今回動かさなかったツールの検出は、消えたにせず対象外として数える。
	// 2回目と同じ内容を Secrets だけでスキャンした回（semgrep のタスクがない）。
	run3, _ := s.Store.CreateScanRunFor(ctx, 1, "", store.RunScope{Raw: `{"include":[],"exclude":[],"tools":["secrets"]}`},
		[]store.NewTask{{Tool: "gitleaks", Category: "secrets", Image: "i"}})
	finish(run3)
	if d, want := diff("/api/scans/"+strconv.FormatInt(run3, 10)+"/diff"), (diffResponse{PreviousScanID: 2, OutOfScope: 3}); d != want {
		t.Fatalf("ツールを外した回: diff = %+v, want %+v", d, want)
	}
	if w := do(t, h, http.MethodGet, "/api/scans/"+strconv.FormatInt(run3, 10), nil, auth...); !strings.Contains(w.Body.String(), `"scope":{"include":[]`) {
		t.Fatalf("スキャンの応答に条件がない: %s", w.Body)
	}
	if w := do(t, h, http.MethodGet, "/api/scans/2", nil, auth...); !strings.Contains(w.Body.String(), `"scope":null`) {
		t.Fatalf("条件なしのスキャンの scope が null でない: %s", w.Body)
	}

	list := func(target string) (int, []store.Finding) {
		t.Helper()
		w := do(t, h, http.MethodGet, target, nil, auth...)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", target, w.Code, w.Body)
		}
		var l listResponse[store.Finding]
		if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		return l.Total, l.Items
	}
	total, items := list("/api/scans/2/findings?change=new")
	if total != 2 {
		t.Fatalf("新規だけ: total = %d", total)
	}
	for _, f := range items {
		if !f.IsNew || f.RuleID == "a" {
			t.Fatalf("新規だけ: %+v", f)
		}
	}
	if _, items := list("/api/scans/2/findings"); len(items) != 3 {
		t.Fatalf("すべて: %d 件", len(items))
	}
	if w := do(t, h, http.MethodGet, "/api/scans/2/findings?change=old", nil, auth...); w.Code != http.StatusBadRequest {
		t.Fatalf("不正な change: %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/scans/999/diff", nil, auth...); w.Code != http.StatusNotFound {
		t.Fatalf("存在しないスキャン: %d", w.Code)
	}
}
