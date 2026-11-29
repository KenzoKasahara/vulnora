package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/KenzoKasahara/vulnora/backend/internal/store"
)

func TestIsCloudModelName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"gemma4:cloud", true},
		{"gpt-oss:120b-cloud", true},
		{"qwen3-coder:480B-Cloud", true},
		{"clef:cloud", true},
		{"gemma4:e4b", false},
		{"qwen3.5:9b", false},
		{"nimble", false},
		{"cloud", false},
		{"cloud:latest", false},
		{"my-cloud-model:7b", false},
		// / を含む名前では、最後の / より後ろの : だけがタグの区切り。
		{"registry.example:cloud/org/model", false},
		{"hf.co/org/model:cloud", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsCloudModelName(tt.name); got != tt.want {
				t.Fatalf("IsCloudModelName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestOllamaRemoteModel(t *testing.T) {
	ctx := context.Background()
	// Ollama の POST /api/show の代わり。alias はクラウドモデルを別名で写したもの（ollama cp）。
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/show" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch req.Model {
		case "alias":
			_, _ = w.Write([]byte(`{"remote_model":"gpt-oss:120b","remote_host":"https://ollama.com:443","capabilities":["completion"]}`))
		case "local":
			_, _ = w.Write([]byte(`{"capabilities":["completion"],"details":{"format":"gguf"}}`))
		case "broken":
			_, _ = w.Write([]byte(`not json`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"model not found"}`))
		}
	}))
	defer ollama.Close()
	// Ollama でない OpenAI 互換の接続先（llama.cpp server など）。/api/show が無い。
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()

	tests := []struct {
		name    string
		baseURL string
		model   string
		want    bool
	}{
		{"別名で写したクラウドモデル", ollama.URL + "/v1", "alias", true},
		{"末尾の / があっても判定する", ollama.URL + "/v1/", "alias", true},
		{"PC で動くモデル", ollama.URL + "/v1", "local", false},
		{"無いモデル", ollama.URL + "/v1", "missing", false},
		{"応答が読めない", ollama.URL + "/v1", "broken", false},
		{"Ollama でない接続先", other.URL + "/v1", "alias", false},
		{"接続できない", "http://127.0.0.1:1/v1", "alias", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := OllamaRemoteModel(ctx, ollama.Client(), tt.baseURL, tt.model); got != tt.want {
				t.Fatalf("OllamaRemoteModel = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateSettingsRejectsCloudModels(t *testing.T) {
	a := &Analyzer{}
	base := DefaultLocalBaseURL(false)
	tests := []struct {
		name                       string
		model, judge, vision, want string
	}{
		{"PC で動くモデルは通す", "gemma4:e4b", "nimble", "qwen3.5:9b", ""},
		{"解析用", "gemma4:cloud", "", "", cloudModelMessage("gemma4:cloud")},
		{"判定用", "m", "gpt-oss:120b-cloud", "", cloudModelMessage("gpt-oss:120b-cloud")},
		{"画像用", "m", "", "qwen3-vl:235b-cloud", cloudModelMessage("qwen3-vl:235b-cloud")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := a.ValidateSettings(base, tt.model, tt.judge, tt.vision); got != tt.want {
				t.Fatalf("ValidateSettings = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckModels(t *testing.T) {
	ctx := context.Background()
	a := &Analyzer{IsRemoteModel: func(_ context.Context, _, model string) bool { return model == "alias" }}
	base := DefaultLocalBaseURL(false)
	if msg := a.CheckModels(ctx, base, "m", "", "nimble"); msg != "" {
		t.Fatalf("PC で動くモデル: %q", msg)
	}
	if msg := a.CheckModels(ctx, base, "m", "alias", ""); msg != cloudModelMessage("alias") {
		t.Fatalf("別名で写したクラウドモデル: %q", msg)
	}
	// IsRemoteModel が無くても、名前で判定する。
	a.IsRemoteModel = nil
	if msg := a.CheckModels(ctx, base, "gemma4:cloud"); msg != cloudModelMessage("gemma4:cloud") {
		t.Fatalf("名前の判定: %q", msg)
	}
}

// listProvider は、Models で返す一覧を指定できる fakeProvider。
type listProvider struct {
	fakeProvider
	models []string
}

func (p *listProvider) Models(context.Context) ([]string, error) { return p.models, nil }

func TestModelsExcludesCloudModels(t *testing.T) {
	ctx := context.Background()
	p := &listProvider{models: []string{"gemma4:e4b", "gemma4:cloud", "gpt-oss:120b-cloud", "alias", "nimble:latest"}}
	a, _, _ := newAnalyzer(t, p)
	a.IsRemoteModel = func(_ context.Context, _, model string) bool { return model == "alias" }
	got, err := a.Models(ctx, DefaultLocalBaseURL(false))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"gemma4:e4b", "nimble:latest"}; !slices.Equal(got, want) {
		t.Fatalf("models = %v, want %v", got, want)
	}
}

// 設定の画面を通さずに DB が書き換えられても、実行の直前にクラウドモデルを止める。
func TestCloudModelsAreNotCalled(t *testing.T) {
	ctx := context.Background()
	remote := func(_ context.Context, _, model string) bool { return model == "alias" }

	t.Run("解析", func(t *testing.T) {
		for _, model := range []string{"gemma4:cloud", "alias"} {
			p := &fakeProvider{text: validOutput(`[]`)}
			a, st, _ := newAnalyzer(t, p)
			a.IsRemoteModel = remote
			f := findByRule(t, seedFindings(t, st), "eval")
			if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), model, "", ""); err != nil {
				t.Fatal(err)
			}
			id, err := a.EnqueueFinding(ctx, f.ID)
			if err != nil {
				t.Fatal(err)
			}
			a.execute(ctx, id)
			an, _ := st.GetAnalysis(ctx, id)
			if len(p.reqs) != 0 || an.Status != store.StatusFailed || an.Error != cloudModelMessage(model) {
				t.Fatalf("%s: reqs = %d, analysis = %+v", model, len(p.reqs), an)
			}
		}
	})

	t.Run("判定", func(t *testing.T) {
		for _, model := range []string{"gpt-oss:120b-cloud", "alias"} {
			d := &fakeDecider{}
			a, st, fs := newJudge(t, d)
			a.IsRemoteModel = remote
			saveDiagram(t, st, false)
			if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "m", model, ""); err != nil {
				t.Fatal(err)
			}
			id, err := a.EnqueueJudgement(ctx, fs[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			a.executeJudgement(ctx, id)
			j, _ := st.GetJudgement(ctx, id)
			if len(d.reqs) != 0 || j.Status != store.StatusFailed || j.Error != cloudModelMessage(model) {
				t.Fatalf("%s: reqs = %d, judgement = %+v", model, len(d.reqs), j)
			}
		}
	})

	t.Run("構成図の画像の読み取り", func(t *testing.T) {
		for _, model := range []string{"qwen3-vl:235b-cloud", "alias"} {
			p := &fakeProvider{}
			a, _, _ := newAnalyzer(t, p)
			a.IsRemoteModel = remote
			if err := a.SaveSettings(ctx, DefaultLocalBaseURL(false), "m", "", model); err != nil {
				t.Fatal(err)
			}
			_, _, err := a.ReadDiagramImage(ctx, []byte("\x89PNG"))
			if len(p.reqs) != 0 || err == nil || err.Error() != cloudModelMessage(model) {
				t.Fatalf("%s: reqs = %d, err = %v", model, len(p.reqs), err)
			}
		}
	})
}
