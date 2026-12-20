package diagram

import (
	"regexp"
	"strings"
)

// YAML は行と字下げだけを見て読む。YAML のライブラリを足さず、必要な項目（サービス名、イメージ、ポートなど）だけを拾う。
// アンカーや複数行の文字列などには対応しない。読めなかった部分は図に出ないだけで、エラーにはしない。

// yline は YAML の1行。コメントと空行は除いてある。
type yline struct {
	indent int
	text   string // 前後の空白を除いた中身
}

func yamlLines(doc string) []yline {
	var out []yline
	for raw := range strings.SplitSeq(doc, "\n") {
		t := strings.TrimLeft(raw, " ")
		indent := len(raw) - len(t)
		t = strings.TrimSpace(stripComment(t))
		if t == "" {
			continue
		}
		out = append(out, yline{indent: indent, text: t})
	}
	return out
}

// stripComment は行末のコメントを除く。引用符の中の # は残す。
func stripComment(s string) string {
	if strings.HasPrefix(s, "#") {
		return ""
	}
	quote := rune(0)
	prev := rune(0)
	for i, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (prev == ' ' || prev == '\t'):
			return s[:i]
		}
		prev = c
	}
	return s
}

// item はリストの項目（"- x"）なら中身を返す。
func item(text string) (string, bool) {
	if text == "-" {
		return "", true
	}
	if rest, ok := strings.CutPrefix(text, "- "); ok {
		return strings.TrimSpace(rest), true
	}
	return "", false
}

// keyValue は "key: value" か "key:" を分ける。リストの項目の中（"- key: value"）も読む。
func keyValue(text string) (key, val string, ok bool) {
	for {
		rest, isItem := item(text)
		if !isItem {
			break
		}
		text = rest
	}
	if k, found := strings.CutSuffix(text, ":"); found && !strings.Contains(k, ": ") {
		return unquote(k), "", true
	}
	k, v, found := strings.Cut(text, ": ")
	if !found {
		return "", "", false
	}
	return unquote(k), unquote(v), true
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// flowList は "[a, b]" の形のリストを分ける。
func flowList(val string) ([]string, bool) {
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, false
	}
	var out []string
	for p := range strings.SplitSeq(val[1:len(val)-1], ",") {
		if p = unquote(p); p != "" {
			out = append(out, p)
		}
	}
	return out, true
}

// --- Docker Compose ---

type composeService struct {
	name      string
	image     string
	ports     []string
	dependsOn []string
}

// parseCompose は Docker Compose のファイルからサービスを読む。
func parseCompose(content string) []composeService {
	lines := yamlLines(content)
	start := -1
	for i, l := range lines {
		if l.indent == 0 && l.text == "services:" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return nil
	}
	var out []composeService
	var cur *composeService
	svcIndent, keyIndent, childIndent := -1, -1, -1
	section := ""
	for _, l := range lines[start:] {
		if l.indent == 0 {
			break
		}
		if svcIndent < 0 {
			svcIndent = l.indent
		}
		if l.indent <= svcIndent {
			cur, keyIndent, section = nil, -1, ""
			if name, _, ok := keyValue(l.text); ok && l.indent == svcIndent {
				out = append(out, composeService{name: name})
				cur = &out[len(out)-1]
			}
			continue
		}
		if cur == nil {
			continue
		}
		if keyIndent < 0 {
			keyIndent = l.indent
		}
		_, isItem := item(l.text)
		if l.indent == keyIndent && !isItem {
			key, val, ok := keyValue(l.text)
			section, childIndent = "", -1
			if !ok {
				continue
			}
			switch key {
			case "image":
				cur.image = val
			case "ports":
				if list, ok := flowList(val); ok {
					for _, p := range list {
						cur.ports = append(cur.ports, publishedPort(p))
					}
				} else {
					section = "ports"
				}
			case "depends_on":
				if list, ok := flowList(val); ok {
					cur.dependsOn = append(cur.dependsOn, list...)
				} else {
					section = "depends_on"
				}
			}
			continue
		}
		switch section {
		case "ports":
			if key, val, ok := keyValue(l.text); ok {
				// 長い書き方（target、published）。
				if key == "published" && val != "" {
					cur.ports = append(cur.ports, val)
				}
			} else if v, ok := item(l.text); ok && v != "" {
				cur.ports = append(cur.ports, publishedPort(unquote(v)))
			}
		case "depends_on":
			if childIndent < 0 {
				childIndent = l.indent
			}
			if l.indent != childIndent {
				continue // condition などの入れ子
			}
			if v, ok := item(l.text); ok {
				if v != "" {
					cur.dependsOn = append(cur.dependsOn, unquote(v))
				}
			} else if key, _, ok := keyValue(l.text); ok {
				cur.dependsOn = append(cur.dependsOn, key)
			}
		}
	}
	return out
}

// publishedPort は "127.0.0.1:8080:80/tcp" のようなポートの指定から、ホスト側（公開される側）を返す。
func publishedPort(spec string) string {
	spec, _, _ = strings.Cut(spec, "/")
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 1:
		return parts[0]
	case 2:
		return parts[0]
	default:
		return strings.Join(parts[:len(parts)-1], ":")
	}
}

func addCompose(g *graph, services []composeService) {
	key := func(name string) string { return "compose:" + name }
	for _, s := range services {
		g.add(key(s.name), s.name, s.image, kindOf(s.image, s.name))
	}
	for _, s := range services {
		from := g.find(key(s.name))
		for _, d := range s.dependsOn {
			g.link(from, g.find(key(d)), "")
		}
		if len(s.ports) > 0 && from >= 0 {
			g.link(g.user(), from, strings.Join(s.ports, ", "))
		}
	}
}

// --- Kubernetes ---

var k8sWorkloads = map[string]bool{
	"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true, "Pod": true,
}

// k8sObject は Kubernetes のマニフェスト1つから拾った項目。
type k8sObject struct {
	kind     string
	name     string
	image    string   // 最初のコンテナのイメージ
	exposed  string   // Service の type が LoadBalancer か NodePort ならその値
	backends []string // Ingress が向かう Service の名前
}

// parseK8s は YAML のファイルから Kubernetes のマニフェストを読む。Kubernetes のマニフェストでない文書は飛ばす。
func parseK8s(content string) []k8sObject {
	var out []k8sObject
	for doc := range strings.SplitSeq("\n"+content, "\n---") {
		var o k8sObject
		hasAPI := false
		inMeta := false
		metaIndent := -1 // metadata の直下の字下げ。labels の中の name を名前と取り違えないために見る
		svcIndent := -1  // Ingress の "service:" の字下げ。その下の name が向かう先
		for _, l := range yamlLines(doc) {
			key, val, ok := keyValue(l.text)
			if !ok {
				continue
			}
			if l.indent == 0 {
				inMeta, metaIndent = key == "metadata", -1
				switch key {
				case "apiVersion":
					hasAPI = true
				case "kind":
					o.kind = val
				}
				continue
			}
			if svcIndent >= 0 && l.indent <= svcIndent {
				svcIndent = -1
			}
			if inMeta && metaIndent < 0 {
				metaIndent = l.indent
			}
			switch {
			case key == "name" && inMeta:
				if l.indent == metaIndent && o.name == "" {
					o.name = val
				}
			case key == "name" && svcIndent >= 0 && val != "":
				o.backends = append(o.backends, val)
			case key == "service" && val == "":
				svcIndent = l.indent
			case key == "serviceName" && val != "":
				o.backends = append(o.backends, val)
			case key == "image" && o.image == "":
				o.image = val
			case key == "type" && (val == "LoadBalancer" || val == "NodePort"):
				o.exposed = val
			}
		}
		if hasAPI && o.kind != "" && o.name != "" {
			out = append(out, o)
		}
	}
	return out
}

// Kubernetes のマニフェストは、ワークロード、外に開いた Service、Ingress の順に図に足す。
// Generate は、全ファイルの結果をためないよう、この3つをファイルを読み直しながら順に呼ぶ（Issue #360）。
func k8sWorkloadKey(name string) string { return "k8s:workload:" + name }
func k8sServiceKey(name string) string  { return "k8s:service:" + name }

func addK8sWorkloads(g *graph, objects []k8sObject) {
	for _, o := range objects {
		if k8sWorkloads[o.kind] {
			g.add(k8sWorkloadKey(o.name), o.name, strings.TrimSpace(o.kind+" "+o.image), kindOf(o.image, o.name))
		}
	}
}

func addK8sServices(g *graph, objects []k8sObject) {
	for _, o := range objects {
		if o.kind == "Service" && o.exposed != "" {
			i := g.add(k8sServiceKey(o.name), o.name, "Service "+o.exposed, kindEntry)
			if i >= 0 {
				g.link(g.user(), i, "")
				g.link(i, g.find(k8sWorkloadKey(o.name)), "")
			}
		}
	}
}

func addK8sIngresses(g *graph, objects []k8sObject) {
	for _, o := range objects {
		if o.kind != "Ingress" {
			continue
		}
		i := g.add("k8s:ingress:"+o.name, o.name, "Ingress", kindEntry)
		if i < 0 {
			continue
		}
		g.link(g.user(), i, "")
		for _, b := range o.backends {
			if to := g.find(k8sServiceKey(b)); to >= 0 {
				g.link(i, to, "")
			} else {
				g.link(i, g.find(k8sWorkloadKey(b)), "")
			}
		}
	}
}

// --- Terraform ---

// tfKinds は図に出す Terraform のリソースの種類。ここに無いもの（IAM、ネットワークの細部など）は出さない。
var tfKinds = map[string]string{
	"aws_lb": kindEntry, "aws_alb": kindEntry, "aws_elb": kindEntry, "aws_api_gateway_rest_api": kindEntry,
	"aws_apigatewayv2_api": kindEntry, "aws_cloudfront_distribution": kindEntry,
	"google_compute_forwarding_rule": kindEntry, "google_compute_global_forwarding_rule": kindEntry,
	"azurerm_lb": kindEntry, "azurerm_application_gateway": kindEntry, "azurerm_frontdoor": kindEntry,

	"aws_instance": kindApp, "aws_ecs_service": kindApp, "aws_lambda_function": kindApp, "aws_eks_cluster": kindApp,
	"aws_autoscaling_group": kindApp, "aws_apprunner_service": kindApp, "aws_elastic_beanstalk_environment": kindApp,
	"google_compute_instance": kindApp, "google_cloud_run_service": kindApp, "google_cloud_run_v2_service": kindApp,
	"google_cloudfunctions_function": kindApp, "google_container_cluster": kindApp,
	"azurerm_linux_virtual_machine": kindApp, "azurerm_windows_virtual_machine": kindApp, "azurerm_virtual_machine": kindApp,
	"azurerm_kubernetes_cluster": kindApp, "azurerm_linux_web_app": kindApp, "azurerm_windows_web_app": kindApp,
	"azurerm_app_service": kindApp, "azurerm_function_app": kindApp, "azurerm_container_app": kindApp,

	"aws_db_instance": kindDB, "aws_rds_cluster": kindDB, "aws_dynamodb_table": kindDB, "aws_redshift_cluster": kindDB,
	"aws_docdb_cluster": kindDB, "aws_opensearch_domain": kindDB, "aws_elasticsearch_domain": kindDB,
	"google_sql_database_instance": kindDB, "google_bigquery_dataset": kindDB, "google_spanner_instance": kindDB,
	"google_firestore_database": kindDB, "azurerm_mssql_server": kindDB, "azurerm_mssql_database": kindDB,
	"azurerm_postgresql_server": kindDB, "azurerm_postgresql_flexible_server": kindDB,
	"azurerm_mysql_server": kindDB, "azurerm_mysql_flexible_server": kindDB, "azurerm_cosmosdb_account": kindDB,

	"aws_elasticache_cluster": kindCache, "aws_elasticache_replication_group": kindCache,
	"google_redis_instance": kindCache, "azurerm_redis_cache": kindCache,

	"aws_sqs_queue": kindQueue, "aws_sns_topic": kindQueue, "aws_kinesis_stream": kindQueue, "aws_msk_cluster": kindQueue,
	"google_pubsub_topic": kindQueue, "azurerm_servicebus_namespace": kindQueue, "azurerm_eventhub_namespace": kindQueue,

	"aws_s3_bucket": kindStorage, "aws_efs_file_system": kindStorage,
	"google_storage_bucket": kindStorage, "azurerm_storage_account": kindStorage,
}

var (
	tfResourceRe = regexp.MustCompile(`^\s*resource\s+"([a-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"`)
	tfRefRe      = regexp.MustCompile(`\b([a-z][a-z0-9_]+)\.([A-Za-z0-9_-]+)\b`)
)

// tfResource は Terraform のリソース1つ。
type tfResource struct {
	typ, name string
	refs      [][2]string // 本体に出てくる、ほかのリソースへの参照（種類と名前）
}

// parseTerraform は .tf のファイルから resource のブロックを読む。HCL は解釈せず、行だけを見る。
func parseTerraform(content string) []tfResource {
	var out []tfResource
	var cur *tfResource
	for line := range strings.SplitSeq(content, "\n") {
		if m := tfResourceRe.FindStringSubmatch(line); m != nil {
			out = append(out, tfResource{typ: m[1], name: m[2]})
			cur = &out[len(out)-1]
			continue
		}
		if strings.HasPrefix(line, "}") {
			cur = nil
			continue
		}
		t := strings.TrimSpace(line)
		if cur == nil || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		for _, m := range tfRefRe.FindAllStringSubmatch(line, -1) {
			if _, ok := tfKinds[m[1]]; ok {
				cur.refs = append(cur.refs, [2]string{m[1], m[2]})
			}
		}
	}
	return out
}

// Terraform は、先にすべてのリソースを図に足し、そのあとで参照をつなぐ。
// Generate は、全ファイルの結果をためないよう、この2つをファイルを読み直しながら順に呼ぶ（Issue #360）。
func tfKey(typ, name string) string { return "tf:" + typ + "." + name }

func addTerraformResources(g *graph, resources []tfResource) {
	for _, r := range resources {
		kind, ok := tfKinds[r.typ]
		if !ok {
			continue
		}
		i := g.add(tfKey(r.typ, r.name), r.name, r.typ, kind)
		if kind == kindEntry && i >= 0 {
			g.link(g.user(), i, "")
		}
	}
}

func addTerraformRefs(g *graph, resources []tfResource) {
	for _, r := range resources {
		from := g.find(tfKey(r.typ, r.name))
		for _, ref := range r.refs {
			g.link(from, g.find(tfKey(ref[0], ref[1])), "")
		}
	}
}
