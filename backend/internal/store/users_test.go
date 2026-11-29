package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KenzoKasahara/vulnora/backend/internal/store/pgtest"
)

func TestFirstUser(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	u, err := s.CreateFirstUser(ctx, "kenzo", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != RoleAdmin || u.OrganizationID != DefaultOrganizationID || u.Disabled || u.MustChangePassword {
		t.Fatalf("最初のアカウントが管理者でない: %+v", u)
	}
	// 利用者が1人でもいれば、もう作れない。
	if _, err := s.CreateFirstUser(ctx, "attacker", "hash-2"); !errors.Is(err, ErrUsersExist) {
		t.Fatalf("2人目を作れた: %v", err)
	}
	if n, _ := s.CountUsers(ctx); n != 1 {
		t.Fatalf("利用者の数 = %d", n)
	}
	got, err := s.GetUserByUsername(ctx, "kenzo")
	if err != nil || got.ID != u.ID || got.PasswordHash != "hash-1" {
		t.Fatalf("got = %+v, err = %v", got, err)
	}
	if _, err := s.GetUserByUsername(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("いない利用者: %v", err)
	}
	if _, err := s.CreateUser(ctx, DefaultOrganizationID, "kenzo", "h", RoleMember, true); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("同じ ID で作れた: %v", err)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	u, err := s.CreateFirstUser(ctx, "kenzo", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	keep, err := s.CreateSession(ctx, u.ID, "hash-a", now.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, u.ID, "hash-b", now.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	se, su, err := s.SessionByHash(ctx, "hash-a")
	if err != nil || se.ID != keep || su.ID != u.ID || !se.LastSeenAt.Equal(now) || !se.ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("session = %+v, user = %+v, err = %v", se, su, err)
	}
	if _, _, err := s.SessionByHash(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("知らないセッション: %v", err)
	}

	// パスワードを変えると、指定したセッション以外は失効する。
	if err := s.SetPassword(ctx, u.ID, "hash-2", false, keep); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SessionByHash(ctx, "hash-a"); err != nil {
		t.Fatalf("残すはずのセッションが消えた: %v", err)
	}
	if _, _, err := s.SessionByHash(ctx, "hash-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ほかのセッションが残っている: %v", err)
	}
	if got, _ := s.GetUser(ctx, u.ID); got.PasswordHash != "hash-2" {
		t.Fatalf("ハッシュが変わっていない: %q", got.PasswordHash)
	}
	// 再設定（残すセッションなし）では、すべて失効し、パスワードの変更を求める印が付く。
	if err := s.SetPassword(ctx, u.ID, "hash-3", true, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SessionByHash(ctx, "hash-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("再設定のあともセッションが残っている: %v", err)
	}
	if got, _ := s.GetUser(ctx, u.ID); !got.MustChangePassword {
		t.Fatal("パスワードの変更を求める印が付いていない")
	}
	if err := s.SetPassword(ctx, 999, "h", false, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("いない利用者: %v", err)
	}

	// 期限を過ぎたものと、長く使われていないものを消す。
	for _, c := range []struct {
		hash    string
		expires time.Duration
	}{{"fresh", 30 * 24 * time.Hour}, {"expired", time.Hour}} {
		if _, err := s.CreateSession(ctx, u.ID, c.hash, now.Add(c.expires)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.CreateSession(ctx, u.ID, "newer", now.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteStaleSessions(ctx, 7*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("期限切れ: 消した数 = %d, err = %v", n, err)
	}
	now = now.Add(7*24*time.Hour - time.Hour) // fresh は 7日と1時間、newer は 7日に1時間足りない
	if n, err := s.DeleteStaleSessions(ctx, 7*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("無操作: 消した数 = %d, err = %v", n, err)
	}
	if _, _, err := s.SessionByHash(ctx, "newer"); err != nil {
		t.Fatalf("使えるはずのセッションが消えた: %v", err)
	}
}

func TestAPITokens(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	u, err := s.CreateFirstUser(ctx, "kenzo", "h")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateUser(ctx, DefaultOrganizationID, "other", "h", RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tok, err := s.CreateAPIToken(ctx, u.ID, "ci", "hash-ci", &expires)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAPIToken(ctx, other.ID, "theirs", "hash-theirs", nil); err != nil {
		t.Fatal(err)
	}
	got, gu, err := s.APITokenByHash(ctx, "hash-ci")
	if err != nil || got.ID != tok.ID || gu.ID != u.ID || got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) || got.LastUsedAt != nil {
		t.Fatalf("token = %+v, user = %+v, err = %v", got, gu, err)
	}
	if err := s.TouchAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListAPITokens(ctx, u.ID)
	if err != nil || len(list) != 1 || list[0].Name != "ci" || list[0].LastUsedAt == nil {
		t.Fatalf("list = %+v, err = %v", list, err)
	}
	// ほかの利用者のトークンは消せない。
	if err := s.DeleteAPIToken(ctx, other.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ほかの利用者のトークンを消せた: %v", err)
	}
	if err := s.DeleteAPIToken(ctx, u.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.APITokenByHash(ctx, "hash-ci"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("消したトークンが残っている: %v", err)
	}
	for i := range MaxAPITokens {
		if _, err := s.CreateAPIToken(ctx, u.ID, "t", "hash-"+strconv.Itoa(i), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateAPIToken(ctx, u.ID, "t", "hash-over", nil); !errors.Is(err, ErrTooManyTokens) {
		t.Fatalf("上限を超えて作れた: %v", err)
	}
}

// TestOrganizationOf は、プロジェクト、スキャン、検出結果から、持ち主の組織を引けることを確かめる。
func TestOrganizationOf(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	org2, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	orgs := []int64{DefaultOrganizationID, org2.ID}
	for i, org := range orgs {
		p, err := s.CreateProject(ctx, org, ProjectInput{Name: "p"})
		if err != nil {
			t.Fatal(err)
		}
		runID, err := s.CreateScanRun(ctx, p.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.InsertFindings(ctx, []Finding{{ScanRunID: runID, ProjectID: p.ID, Tool: "t", Category: "sast", RuleID: "r", Title: "x", Severity: "high", Priority: 1}}); err != nil {
			t.Fatal(err)
		}
		id := int64(i + 1)
		for _, kind := range []string{OwnerProject, OwnerScan, OwnerFinding} {
			if got, err := s.OrganizationOf(ctx, kind, id); err != nil || got != org {
				t.Fatalf("%s %d: org = %d, want %d, err = %v", kind, id, got, org, err)
			}
		}
		// 一覧には、その組織のプロジェクトだけが出る。
		list, total, err := s.ListProjects(ctx, org, 0, 10)
		if err != nil || total != 1 || len(list) != 1 || list[0].ID != p.ID {
			t.Fatalf("org %d の一覧: %+v, total = %d, err = %v", org, list, total, err)
		}
	}
	for _, kind := range []string{OwnerProject, OwnerScan, OwnerFinding, "unknown"} {
		if _, err := s.OrganizationOf(ctx, kind, 999); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: 無い ID で ErrNotFound にならない: %v", kind, err)
		}
	}
}

// TestAuditActor は、監査ログに、誰の操作かが残ることを確かめる。
func TestAuditActor(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if err := s.AddAuditLog(ctx, "system.action", "project", 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAuditLog(WithActor(ctx, 7), "project.create", "project", 1, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT action, user_id FROM audit_logs ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action string
		var userID sql.NullInt64
		if err := rows.Scan(&action, &userID); err != nil {
			t.Fatal(err)
		}
		if userID.Valid {
			action += ":" + strconv.FormatInt(userID.Int64, 10)
		}
		got = append(got, action)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := "system.action,project.create:7"; strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

// TestTOTPStore は、TOTP の登録、同じコードの使い回しの拒否、復旧コードが1回しか使えないことを確かめる（Issue #81）。
func TestTOTPStore(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	u, err := s.CreateFirstUser(ctx, "kenzo", "h")
	if err != nil {
		t.Fatal(err)
	}
	// 登録を始める前は、有効にできない。
	if err := s.EnableTOTP(ctx, u.ID, 100, []string{"a"}); !errors.Is(err, ErrTOTPEnabled) {
		t.Fatalf("キーが無いのに有効にできた: %v", err)
	}
	if err := s.SetTOTPPending(ctx, u.ID, "sealed-1"); err != nil {
		t.Fatal(err)
	}
	// 登録の途中なら、やり直せる。
	if err := s.SetTOTPPending(ctx, u.ID, "sealed-2"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTOTP(ctx, u.ID, 100, []string{"hash-a", "hash-b"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUser(ctx, u.ID)
	if err != nil || !got.TOTPEnabled || got.TOTPSecret != "sealed-2" || got.TOTPLastStep != 100 {
		t.Fatalf("got = %+v, err = %v", got, err)
	}
	// 有効なキーは、差し替えられない。
	if err := s.SetTOTPPending(ctx, u.ID, "sealed-3"); !errors.Is(err, ErrTOTPEnabled) {
		t.Fatalf("有効なキーを差し替えられた: %v", err)
	}
	// 同じか前の区切りのコードは、受け付けない。
	for _, tt := range []struct {
		step int64
		want bool
	}{{100, false}, {99, false}, {101, true}, {101, false}, {103, true}, {102, false}} {
		if ok, err := s.AdvanceTOTPStep(ctx, u.ID, tt.step); err != nil || ok != tt.want {
			t.Fatalf("step %d: ok = %v, want %v, err = %v", tt.step, ok, tt.want, err)
		}
	}
	// 復旧コードは1回だけ。ほかの利用者のコードは使えない。
	other, err := s.CreateUser(ctx, DefaultOrganizationID, "other", "h", RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		userID int64
		hash   string
		want   bool
	}{
		{"ほかの利用者", other.ID, "hash-a", false},
		{"知らないコード", u.ID, "hash-x", false},
		{"1回目", u.ID, "hash-a", true},
		{"2回目", u.ID, "hash-a", false},
	} {
		if ok, err := s.UseRecoveryCode(ctx, tt.userID, tt.hash); err != nil || ok != tt.want {
			t.Fatalf("%s: ok = %v, want %v, err = %v", tt.name, ok, tt.want, err)
		}
	}
	if n, err := s.CountRecoveryCodes(ctx, u.ID); err != nil || n != 1 {
		t.Fatalf("残り = %d, err = %v", n, err)
	}
	// 解除すると、キーも復旧コードも消える。利用者を消したときも、復旧コードは残らない。
	if err := s.DisableTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUser(ctx, u.ID)
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); got.TOTPEnabled || got.TOTPSecret != "" || got.TOTPLastStep != 0 || n != 0 {
		t.Fatalf("解除のあと: %+v, 復旧コード = %d", got, n)
	}
	if err := s.DisableTOTP(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("いない利用者: %v", err)
	}
}

// 同じ組織の管理者2人を、別々の接続から同時に外しても、ログインできる管理者が1人残る（Issue #155）。
// Store は接続を1本にしているので、同じ Store どうしでは直列になる。②でプロセスが複数ある場合を考え、
// 同じ DB を2つの Store で開いて確かめる。
func TestLastAdminConcurrent(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.SchemaDSN(t)
	a, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })

	ops := []struct {
		name string
		run  func(j int, s *Store, id int64) error // j は何番目の操作か（混ぜた組み合わせで使う）
	}{
		{"ロールの変更", func(_ int, s *Store, id int64) error {
			_, _, err := s.UpdateUser(ctx, DefaultOrganizationID, id, RoleMember, false)
			return err
		}},
		{"停止", func(_ int, s *Store, id int64) error {
			_, _, err := s.UpdateUser(ctx, DefaultOrganizationID, id, RoleAdmin, true)
			return err
		}},
		{"削除", func(_ int, s *Store, id int64) error { return s.DeleteUser(ctx, DefaultOrganizationID, id) }},
		{"ロールの変更と削除", func(j int, s *Store, id int64) error {
			if j == 0 {
				_, _, err := s.UpdateUser(ctx, DefaultOrganizationID, id, RoleMember, false)
				return err
			}
			return s.DeleteUser(ctx, DefaultOrganizationID, id)
		}},
	}
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			for i := range 20 {
				var ids [2]int64
				for j := range ids {
					u, err := a.CreateUser(ctx, DefaultOrganizationID, op.name+strconv.Itoa(i)+"-"+strconv.Itoa(j)+"@example.com", "h", RoleAdmin, false)
					if err != nil {
						t.Fatal(err)
					}
					ids[j] = u.ID
				}
				start := make(chan struct{})
				errs := make(chan error, 2)
				var wg sync.WaitGroup
				for j, s := range []*Store{a, b} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						errs <- op.run(j, s, ids[j])
					}()
				}
				close(start)
				wg.Wait()
				close(errs)
				failed := 0
				for err := range errs {
					if errors.Is(err, ErrLastAdmin) {
						failed++
					} else if err != nil {
						t.Fatal(err)
					}
				}
				if failed != 1 {
					t.Fatalf("%d 回目: 断られた数 = %d（1 のはず）", i, failed)
				}
				var n int
				if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE organization_id = ? AND role = ? AND disabled = 0`,
					DefaultOrganizationID, RoleAdmin).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n != 1 {
					t.Fatalf("%d 回目: ログインできる管理者 = %d", i, n)
				}
				// 残った1人を次の回のために片付ける（管理者が1人もいない状態から始める）。
				if _, err := a.db.ExecContext(ctx, `DELETE FROM users WHERE organization_id = ?`, DefaultOrganizationID); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
