package server

import (
	"context"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/credential"
)

// fakeCreds は OS の資格情報ストアの代わり。
type fakeCreds struct {
	m    map[string]string
	fail bool
}

func (f *fakeCreds) Get(ref string) (string, error) {
	if f.fail {
		return "", credential.ErrUnavailable
	}
	v, ok := f.m[ref]
	if !ok {
		return "", credential.ErrNotFound
	}
	return v, nil
}

func (f *fakeCreds) Set(ref, v string) error {
	if f.fail {
		return credential.ErrUnavailable
	}
	f.m[ref] = v
	return nil
}

func (f *fakeCreds) Delete(ref string) error {
	if f.fail {
		return credential.ErrUnavailable
	}
	if _, ok := f.m[ref]; !ok {
		return credential.ErrNotFound
	}
	delete(f.m, ref)
	return nil
}

func auditCount(t *testing.T, s *Server, where string) int {
	t.Helper()
	db := rawDB(t, s)
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_logs WHERE `+where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
