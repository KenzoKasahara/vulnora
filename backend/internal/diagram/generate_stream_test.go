package diagram

import (
	"fmt"
	"strings"
	"testing"
)

// addK8s と addTerraform は、Issue #360 より前の、全ファイルの結果をまとめて足す形。
func addK8s(g *graph, objects []k8sObject) {
	addK8sWorkloads(g, objects)
	addK8sServices(g, objects)
	addK8sIngresses(g, objects)
}

func addTerraform(g *graph, resources []tfResource) {
	addTerraformResources(g, resources)
	addTerraformRefs(g, resources)
}

// generateAllAtOnce は、Issue #360 より前の Generate の IaC の部分。全ファイルの読み取り結果をためてから、まとめて図に足す。
// ファイルを読み直す今の Generate と、同じ図ができることを比べるために使う。
func generateAllAtOnce(t *testing.T, dir string) string {
	t.Helper()
	tr, closeTree, err := openTree(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTree()
	g := newGraph()
	for _, p := range tr.compose {
		if body, ok := tr.read(p); ok {
			addCompose(g, parseCompose(body))
		}
	}
	var objects []k8sObject
	for _, p := range tr.yaml {
		if body, ok := tr.read(p); ok && strings.Contains(body, "apiVersion:") {
			objects = append(objects, parseK8s(body)...)
		}
	}
	addK8s(g, objects)
	var resources []tfResource
	for _, p := range tr.tf {
		if body, ok := tr.read(p); ok {
			resources = append(resources, parseTerraform(body)...)
		}
	}
	addTerraform(g, resources)
	return g.render(IaCNote)
}

// Issue #360: ファイルを読み直しながら足しても、全ファイルの結果をためてから足したときと同じ図になる。
// ファイルをまたぐ参照（先に読むファイルが、あとで読むファイルの部品を指す）と、部品の数の上限を超える場合を試す。
func TestGenerateStreamingMatchesAllAtOnce(t *testing.T) {
	k8s := func(kind, name, extra string) string {
		return "apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n" + extra
	}
	ingress := k8s("Ingress", "front", "spec:\n  rules:\n    - http:\n        paths:\n          - backend:\n              service:\n                name: web\n          - backend:\n              service:\n                name: api\n")
	small := map[string]string{
		"u1/docker-compose.yml": composeSample,
		// a が先に読まれ、b と c の部品を指す。
		"u1/k8s/a.yaml": ingress,
		"u1/k8s/b.yaml": k8s("Service", "web", "spec:\n  type: LoadBalancer\n") + "---\n" + k8s("Deployment", "web", "spec:\n  template:\n    spec:\n      containers:\n        - image: nginx:1\n"),
		"u1/k8s/c.yaml": k8s("Deployment", "api", "spec:\n  template:\n    spec:\n      containers:\n        - image: node:22\n"),
		"u1/tf/1.tf":    "resource \"aws_lb\" \"front\" {\n  target = aws_ecs_service.app.id\n}\n",
		"u1/tf/2.tf":    "resource \"aws_ecs_service\" \"app\" {\n  db = aws_db_instance.main.address\n}\n",
		"u1/tf/3.tf":    "resource \"aws_db_instance\" \"main\" {\n}\n",
	}

	// 部品の上限（maxNodes）を超える場合。どの部品が残るかは、足す順で決まる。
	large := map[string]string{"u1/k8s/a.yaml": ingress}
	var docs []string
	for i := range maxNodes {
		docs = append(docs, k8s("Deployment", fmt.Sprintf("w%02d", i), ""))
	}
	large["u1/k8s/b.yaml"] = strings.Join(docs, "---\n")
	large["u1/k8s/c.yaml"] = k8s("Service", "web", "spec:\n  type: NodePort\n") + "---\n" + k8s("Deployment", "web", "")
	for i := range maxNodes {
		large[fmt.Sprintf("u1/tf/%02d.tf", i)] = fmt.Sprintf("resource \"aws_instance\" \"i%02d\" {\n  lb = aws_lb.front.arn\n}\n", i)
	}
	large["u1/tf/zz.tf"] = "resource \"aws_lb\" \"front\" {\n}\n"

	for name, files := range map[string]map[string]string{"small": small, "large": large} {
		t.Run(name, func(t *testing.T) {
			root := writeTree(t, files)
			got, err := Generate(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			want := generateAllAtOnce(t, root)
			if got.Mermaid != want {
				t.Fatalf("図が変わった\n--- 読み直し\n%s\n--- まとめて\n%s", got.Mermaid, want)
			}
		})
	}

	// small では、ファイルをまたぐつながりが図に出ていること（比べる両方が、つながりを落としていないこと）を確かめる。
	got, err := Generate(t.Context(), writeTree(t, small))
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"front", "web", "api", "app", "main"} {
		if !strings.Contains(got.Mermaid, label) {
			t.Fatalf("%s が図に無い\n%s", label, got.Mermaid)
		}
	}
	if n := strings.Count(got.Mermaid, "-->"); n < 6 {
		t.Fatalf("ファイルをまたぐつながりが足りない（%d 本）\n%s", n, got.Mermaid)
	}
}
