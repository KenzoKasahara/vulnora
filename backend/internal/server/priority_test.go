package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/intel"
)

// Issue #52: EPSS・KEV による加点の設定の API。
func TestPrioritySettingsAPI(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	auth := []reqOpt{withCookie(testToken), withOrigin(testOrig)}
	jsonAuth := append([]reqOpt{withJSON()}, auth...)

	get := func() prioritySettingsResp {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/settings/priority", nil, auth...)
		var got prioritySettingsResp
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil {
			t.Fatalf("get: %d %s (%v)", w.Code, w.Body, err)
		}
		return got
	}

	// 既定値。データを取得していなければ、状態は空。
	got := get()
	if got.EPSSThreshold != intel.DefaultEPSSThreshold || got.DefaultEPSSThreshold != intel.DefaultEPSSThreshold || got.Intel != (intel.Status{}) {
		t.Fatalf("既定 = %+v", got)
	}

	tests := []struct {
		name string
		body string
		opts []reqOpt
		want int
	}{
		{"認証なし", `{"epssThreshold":0.2}`, []reqOpt{withJSON(), withOrigin(testOrig)}, http.StatusUnauthorized},
		{"Origin なし", `{"epssThreshold":0.2}`, []reqOpt{withJSON(), withCookie(testToken)}, http.StatusForbidden},
		{"0 は不可", `{"epssThreshold":0}`, jsonAuth, http.StatusBadRequest},
		{"負", `{"epssThreshold":-0.1}`, jsonAuth, http.StatusBadRequest},
		{"1 より大きい", `{"epssThreshold":1.5}`, jsonAuth, http.StatusBadRequest},
		{"省略", `{}`, jsonAuth, http.StatusBadRequest},
		{"数値でない", `{"epssThreshold":"0.2"}`, jsonAuth, http.StatusBadRequest},
		{"知らない項目", `{"epssThreshold":0.2,"kev":false}`, jsonAuth, http.StatusBadRequest},
		{"変更", `{"epssThreshold":0.25}`, jsonAuth, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := do(t, h, http.MethodPut, "/api/settings/priority", strings.NewReader(tt.body), tt.opts...); w.Code != tt.want {
				t.Fatalf("status = %d, want %d (%s)", w.Code, tt.want, w.Body)
			}
		})
	}
	if got := get(); got.EPSSThreshold != 0.25 {
		t.Fatalf("変更後 = %+v", got)
	}
	// スキャン側が同じ値を使う。
	if v, err := s.Scanner.EPSSThreshold(context.Background()); err != nil || v != 0.25 {
		t.Fatalf("scanner = %v, err = %v", v, err)
	}
	// 監査ログに残す。
	db := rawDB(t, s)
	var action, detail string
	if err := db.QueryRowContext(context.Background(), `SELECT action, detail FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&action, &detail); err != nil {
		t.Fatal(err)
	}
	if action != "settings.priority.update" || detail != "epssThreshold=0.25" {
		t.Fatalf("audit = %q %q", action, detail)
	}
}
