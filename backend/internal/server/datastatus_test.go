package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/scan"
	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

// noImagesRunner は、docker image inspect に「イメージが無い」と答える。
type noImagesRunner struct{}

func (noImagesRunner) Run(context.Context, string, []string) (scan.Result, error) {
	return scan.Result{ExitCode: 1, Stderr: "Error: No such image: x"}, nil
}

// Issue #218: update-db で取得したデータの状態の API。閲覧者から読め、ログインしていなければ断る。
func TestDataStatusAPI(t *testing.T) {
	s := newTestServer(t)
	s.Scanner.Runner = noImagesRunner{}
	s.Now = func() time.Time { return time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC) }
	const viewerToken = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	addTestUser(t, s, store.DefaultOrganizationID, "viewer@example.com", store.RoleViewer, viewerToken)
	h := s.Handler()

	if w := do(t, h, http.MethodGet, "/api/data-status", nil, withOrigin(testOrig)); w.Code != http.StatusUnauthorized {
		t.Fatalf("認証なし: %d", w.Code)
	}
	w := do(t, h, http.MethodGet, "/api/data-status", nil, withCookie(viewerToken), withOrigin(testOrig))
	var got scan.DataStatus
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil {
		t.Fatalf("閲覧者: %d %s (%v)", w.Code, w.Body, err)
	}
	want := scan.DataStatus{
		StaleAfterDays: 7,
		TrivyDB:        scan.DataItem{State: scan.DataMissing},
		EPSS:           scan.DataItem{State: scan.DataMissing},
		KEV:            scan.DataItem{State: scan.DataMissing},
		Images:         scan.ImagesMissing,
		NeedsUpdate:    true,
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
