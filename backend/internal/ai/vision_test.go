package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseReading(t *testing.T) {
	ok := `{"nodes":[{"id":"a","label":"API token=` + fakeSecretLn + `","path":"app/api","zone":"AWS","kind":"service"}],"edges":[{"from":"a","to":"a"}]}`
	r, err := parseReading("```json\n" + ok + "\n```")
	if err != nil || len(r.Nodes) != 1 || strings.Contains(r.Nodes[0].Label, fakeSecretLn) || !strings.Contains(r.Nodes[0].Label, Masked) {
		t.Fatalf("r = %+v, err = %v", r, err)
	}
	many := `{"nodes":[` + strings.TrimSuffix(strings.Repeat(`{"id":"a","label":"x","path":"","zone":"","kind":"service"},`, maxReadingItems+1), ",") + `],"edges":[]}`
	for name, text := range map[string]string{
		"JSON でない":   "読み取れませんでした",
		"知らない項目":     `{"nodes":[],"edges":[],"note":"x"}`,
		"nodes が無い":  `{"edges":[]}`,
		"知らない種類":     `{"nodes":[{"id":"a","label":"x","path":"","zone":"","kind":"robot"}],"edges":[]}`,
		"部品が多すぎる":    many,
		"JSON が2つ続く": `{"nodes":[],"edges":[]}{"nodes":[],"edges":[]}`,
	} {
		var pe *ProviderError
		if _, err := parseReading(text); !errors.As(err, &pe) || pe != errInvalidReading {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestReadDiagramImage(t *testing.T) {
	ctx := context.Background()
	p := &fakeProvider{text: `{"nodes":[{"id":"a","label":"Web","path":"","zone":"","kind":"service"},{"id":"b","label":"DB","path":"","zone":"","kind":"datastore"}],"edges":[{"from":"a","to":"b"}]}`}
	a, _, _ := newAnalyzer(t, p)
	if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "chat-model", "", "vision-model"); err != nil {
		t.Fatal(err)
	}
	mermaid, model, err := a.ReadDiagramImage(ctx, []byte("\x89PNG"))
	if err != nil || model != "vision-model" || !strings.Contains(mermaid, "n0 --> n1") {
		t.Fatalf("mermaid = %q, model = %s, err = %v", mermaid, model, err)
	}
	req := p.reqs[0]
	if req.Model != "vision-model" || !req.NoThinking || len(req.Images) != 1 || req.System != visionSystem || req.MaxTokens != visionMaxOutputTokens {
		t.Fatalf("request = %+v", req)
	}
	var schema map[string]any
	if err := json.Unmarshal(req.Schema, &schema); err != nil {
		t.Fatalf("スキーマが JSON でない: %v", err)
	}

	// 同時に読み取るのは1枚だけ。
	a.visionMu.Lock()
	if _, _, err := a.ReadDiagramImage(ctx, []byte("\x89PNG")); !errors.Is(err, ErrVisionBusy) {
		t.Fatalf("同時の読み取りの err = %v", err)
	}
	a.visionMu.Unlock()

	// 接続先がループバックでなければ送らない。
	if err := a.SaveSettings(ctx, "https://api.example.com/v1", "m", "", ""); err != nil {
		t.Fatal(err)
	}
	n := len(p.reqs)
	if _, _, err := a.ReadDiagramImage(ctx, []byte("\x89PNG")); err == nil || len(p.reqs) != n {
		t.Fatalf("外部の接続先に送った: %v", err)
	}
}
