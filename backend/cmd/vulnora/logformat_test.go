package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/config"
)

// TestNewLoggerJSON は、json のとき各行が1つの JSON で、付けたフィールドがそのまま入ることを確かめる（Issue #329）。
// 値に改行や引用符があっても、1つのログが複数の行に分かれない（ログの行を偽装されない）こと。
func TestNewLoggerJSON(t *testing.T) {
	var buf bytes.Buffer
	log := newLogger(&buf, config.LogFormatJSON)
	log.Info("request", "requestId", "abc123", "status", 200)
	log.With("scanRunId", int64(7)).Warn("tool failed", "error", "line1\nlevel=ERROR msg=\"forged\"")

	var lines []map[string]any
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("JSON として読めない行: %q: %v", sc.Text(), err)
		}
		lines = append(lines, m)
	}
	if len(lines) != 2 {
		t.Fatalf("行の数 = %d, want 2", len(lines))
	}
	if lines[0]["msg"] != "request" || lines[0]["requestId"] != "abc123" || lines[0]["status"] != float64(200) || lines[0]["level"] != "INFO" {
		t.Fatalf("1行目のフィールドが違う: %v", lines[0])
	}
	if lines[1]["scanRunId"] != float64(7) || lines[1]["level"] != "WARN" || lines[1]["error"] != "line1\nlevel=ERROR msg=\"forged\"" {
		t.Fatalf("2行目のフィールドが違う: %v", lines[1])
	}
}

// TestNewLoggerText は、空と text のとき、いままでと同じテキスト形式で出ることを確かめる（①を壊さない）。
func TestNewLoggerText(t *testing.T) {
	for _, format := range []string{"", config.LogFormatText} {
		t.Run("format="+format, func(t *testing.T) {
			var buf bytes.Buffer
			newLogger(&buf, format).Info("request", "requestId", "abc123")
			out := buf.String()
			if strings.HasPrefix(out, "{") || !strings.Contains(out, "level=INFO msg=request requestId=abc123") {
				t.Fatalf("テキスト形式でない: %q", out)
			}
		})
	}
}
