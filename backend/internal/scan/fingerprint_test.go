package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func line(i int) *int { return &i }

// fingerprints は findings に識別子を付けて返す。
func fingerprints(t *testing.T, key []byte, src string, fs ...store.Finding) []string {
	t.Helper()
	fp, err := NewFingerprinter(key, src)
	if err != nil {
		t.Fatal(err)
	}
	defer fp.Close()
	fp.Assign(fs)
	out := make([]string, len(fs))
	for i, f := range fs {
		if len(f.Fingerprint) != 64 {
			t.Fatalf("fingerprint %q", f.Fingerprint)
		}
		out[i] = f.Fingerprint
	}
	return out
}

func TestFingerprint(t *testing.T) {
	src := t.TempDir()
	// テスト用の無効な値（要件定義書 v3「テスト方針」）。internal/ai のテストと同じ形にする
	const fakeGHToken = "ghp_000000000000000000000000000000000001"
	writeFile(t, filepath.Join(src, "u1", "app.py"), "import os\nquery = 'SELECT ' + x\nprint(1)\nquery = 'SELECT ' + x\n")
	// u2 は u1 の新しい版。先頭に行が増えて、同じ行が1行下にずれている
	writeFile(t, filepath.Join(src, "u2", "app.py"), "# header\nimport os\n    query = 'SELECT ' + x   \nprint(1)\nquery = 'SELECT ' + x\n")
	writeFile(t, filepath.Join(src, "u1", "config.py"), "token = \""+fakeGHToken+"\"\n")
	writeFile(t, filepath.Join(filepath.Dir(src), "outside.txt"), "query = 'SELECT ' + x\n")
	key := bytes.Repeat([]byte{1}, fingerprintKeyBytes)

	sast := func(path string, start int, msg string) store.Finding {
		return store.Finding{Tool: "semgrep", Category: CategorySAST, RuleID: "sqli", FilePath: path, StartLine: line(start), EndLine: line(start), Message: msg}
	}
	sca := func(path, pkg, ver string) store.Finding {
		return store.Finding{Tool: "trivy", Category: CategorySCA, RuleID: "CVE-2026-0001", FilePath: path, PackageName: pkg, InstalledVersion: ver}
	}

	got := fingerprints(t, key, src,
		sast("u1/app.py", 2, "m"),                        // 0
		sast("u1/app.py", 4, "m"),                        // 1: 同じファイルの同じ内容の2つ目
		sast("u2/app.py", 3, "m"),                        // 2: 行がずれ、前後の空白が増えた同じ行
		sast("u2/app.py", 5, "m"),                        // 3
		sast("u1/app.py", 3, "m"),                        // 4: 内容の違う行
		sca("u1/package-lock.json", "lodash", "4.17.20"), // 5
		sca("u2/package-lock.json", "lodash", "4.17.21"), // 6: 版を上げても脆弱なまま
		sca("u1/package-lock.json", "minimist", "1.2.0"), // 7: 別のパッケージ
		sast("u1/missing.py", 1, "m1"),                   // 8: 読めないファイルはメッセージで判定
		sast("u1/missing.py", 1, "m2"),                   // 9
		sast("../outside.txt", 1, "m"),                   // 10: スキャン対象の外は読まない
		sast("u1/app.py", 99, "m"),                       // 11: 行が範囲外ならメッセージで判定
	)
	tests := []struct {
		name string
		a, b int
		same bool
	}{
		{"行がずれても同じ検出", 0, 2, true},
		{"同じ内容の2つ目も版をまたいで対応する", 1, 3, true},
		{"同じファイルの同じ内容は区別する", 0, 1, false},
		{"内容が違えば別の検出", 0, 4, false},
		{"SCA は版を上げても同じ検出", 5, 6, true},
		{"SCA は別のパッケージなら別の検出", 5, 7, false},
		{"読めないファイルはメッセージで区別する", 8, 9, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if (got[tt.a] == got[tt.b]) != tt.same {
				t.Fatalf("got[%d] = %s, got[%d] = %s, same = %v", tt.a, got[tt.a], tt.b, got[tt.b], tt.same)
			}
		})
	}

	// スキャン対象の外のファイルは読まず、メッセージで判定する（同じメッセージの行番号なしの検出と同じ値になる）
	outside := fingerprints(t, key, src, store.Finding{Tool: "semgrep", Category: CategorySAST, RuleID: "sqli", FilePath: "../outside.txt", Message: "m"})
	if got[10] != outside[0] {
		t.Fatal("スキャン対象の外のファイルを読んでいる")
	}
	// 行が範囲外なら、行番号なしの検出と同じくメッセージで判定する
	noLine := fingerprints(t, key, src, store.Finding{Tool: "semgrep", Category: CategorySAST, RuleID: "sqli", FilePath: "u1/app.py", Message: "m"})
	if got[11] != noLine[0] {
		t.Fatal("範囲外の行をメッセージで判定していない")
	}

	// 同じ入力なら毎回同じ値。鍵が違えば別の値
	again := fingerprints(t, key, src, sast("u1/app.py", 2, "m"))
	other := fingerprints(t, bytes.Repeat([]byte{2}, fingerprintKeyBytes), src, sast("u1/app.py", 2, "m"))
	if again[0] != got[0] || other[0] == got[0] {
		t.Fatalf("again = %s, other = %s, got = %s", again[0], other[0], got[0])
	}

	// Secrets: 識別子にシークレットの値が現れない
	sec := fingerprints(t, key, src, store.Finding{Tool: "gitleaks", Category: CategorySecrets, RuleID: "github-pat", FilePath: "u1/config.py", StartLine: line(1), EndLine: line(1)})
	if strings.Contains(sec[0], fakeGHToken) || strings.Contains(sec[0], "ghp_") {
		t.Fatalf("fingerprint = %s", sec[0])
	}
}

func TestSplitUpload(t *testing.T) {
	tests := []struct{ in, upload, rest string }{
		{"u1/app.py", "u1", "app.py"},
		{"u12/src/a/b.go", "u12", "src/a/b.go"},
		{"app.py", "", "app.py"},
		{"ux/app.py", "", "ux/app.py"},
		{"u1", "", "u1"},
	}
	for _, tt := range tests {
		if u, r := splitUpload(tt.in); u != tt.upload || r != tt.rest {
			t.Errorf("splitUpload(%q) = %q, %q", tt.in, u, r)
		}
	}
}

func TestLoadOrCreateFingerprintKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fingerprint-key")
	k1, err := LoadOrCreateFingerprintKey(path)
	if err != nil || len(k1) != fingerprintKeyBytes {
		t.Fatalf("key = %x, err = %v", k1, err)
	}
	k2, err := LoadOrCreateFingerprintKey(path)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("2回目に別の鍵: err = %v", err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %v", st.Mode().Perm())
		}
	}
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateFingerprintKey(path); err == nil {
		t.Fatal("壊れた鍵ファイルを受け付けた")
	}
}
