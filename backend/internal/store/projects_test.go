package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Issue #27、#109: 目標日が今日より前なら過ぎている。当日は過ぎていない。今日は利用者の PC のタイムゾーンで決める。
func TestTargetOverdue(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.Local) }
	tests := []struct {
		name string
		ends string
		want bool
	}{
		{"未設定", "", false},
		{"昨日", "2026-11-10", true},
		{"今日", "2026-11-11", false},
		{"明日", "2026-11-12", false},
		{"去年", "2025-12-31", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: tt.name, TargetDate: tt.ends})
			if err != nil {
				t.Fatal(err)
			}
			if p.TargetDate != tt.ends || p.TargetOverdue != tt.want {
				t.Fatalf("create = %q %v, want %q %v", p.TargetDate, p.TargetOverdue, tt.ends, tt.want)
			}
			got, err := s.GetProject(ctx, p.ID)
			if err != nil || got.TargetDate != tt.ends || got.TargetOverdue != tt.want {
				t.Fatalf("get = %+v, err = %v", got, err)
			}
		})
	}

	// 日付が変わると、同じプロジェクトが期限切れになる
	p, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "x", TargetDate: "2026-11-11"})
	s.now = func() time.Time { return time.Date(2026, 11, 12, 0, 0, 1, 0, time.Local) }
	list, _, err := s.ListProjects(ctx, DefaultOrganizationID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range list {
		if q.ID == p.ID && !q.TargetOverdue {
			t.Fatalf("翌日の一覧で期限切れになっていない: %+v", q)
		}
	}
}

func TestUpdateProject(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	p, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	tests := []struct {
		name    string
		in      ProjectInput
		changed []string
	}{
		{"目標日を設定", ProjectInput{Name: "p", TargetDate: "2027-03-31"}, []string{"targetDate"}},
		{"変更なし", ProjectInput{Name: "p", TargetDate: "2027-03-31"}, nil},
		{"名前だけ変更", ProjectInput{Name: "q", TargetDate: "2027-03-31"}, []string{"name"}},
		{"両方変更（目標日を外す）", ProjectInput{Name: "r"}, []string{"name", "targetDate"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed, err := s.UpdateProject(ctx, p.ID, tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(changed, tt.changed) {
				t.Fatalf("changed = %v, want %v", changed, tt.changed)
			}
			if got.Name != tt.in.Name || got.TargetDate != tt.in.TargetDate {
				t.Fatalf("got = %+v", got)
			}
		})
	}
	if _, _, err := s.UpdateProject(ctx, 999, ProjectInput{Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("存在しないプロジェクト: err = %v", err)
	}
}

// Issue #248: スキャンの条件の読み書き。いままでのプロジェクトとスキャンは空（条件なし）になる（マイグレーション 0019）。
func TestScanScope(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	p, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p"})
	if raw, err := s.ScanScope(ctx, p.ID); err != nil || raw != "" {
		t.Fatalf("作ったばかり: %q, %v", raw, err)
	}
	runID, err := s.CreateScanRun(ctx, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var runScope string
	if err := s.db.QueryRowContext(ctx, `SELECT scope FROM scan_runs WHERE id = ?`, runID).Scan(&runScope); err != nil || runScope != "" {
		t.Fatalf("scan_runs.scope = %q, %v", runScope, err)
	}

	const raw = `{"include":["src/"],"exclude":[],"tools":["sast"]}`
	steps := []struct {
		name    string
		raw     string
		changed bool
	}{
		{"保存", raw, true},
		{"同じ内容", raw, false},
		{"条件なしに戻す", "", true},
	}
	for _, tt := range steps {
		changed, err := s.SetScanScope(ctx, p.ID, tt.raw)
		if err != nil || changed != tt.changed {
			t.Fatalf("%s: changed = %v, err = %v", tt.name, changed, err)
		}
		if got, err := s.ScanScope(ctx, p.ID); err != nil || got != tt.raw {
			t.Fatalf("%s: got = %q, err = %v", tt.name, got, err)
		}
	}
	if _, err := s.ScanScope(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("存在しないプロジェクト（読む）: err = %v", err)
	}
	if _, err := s.SetScanScope(ctx, 999, raw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("存在しないプロジェクト（書く）: err = %v", err)
	}
}
