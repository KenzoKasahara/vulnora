package diagram

import (
	"path"
	"regexp"
	"strings"
)

// maxDepFiles は読む依存関係のファイルの数の上限。
const maxDepFiles = 30

// depEcosystem は依存関係のファイルの名前（小文字）から、言語や実行環境の呼び名を返す。対象でなければ空。
func depEcosystem(base string) string {
	switch {
	case base == "go.mod":
		return "Go"
	case base == "package.json":
		return "Node.js"
	case base == "pyproject.toml", base == "pipfile", strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return "Python"
	case base == "pom.xml", base == "build.gradle", base == "build.gradle.kts":
		return "Java"
	case base == "gemfile":
		return "Ruby"
	case base == "composer.json":
		return "PHP"
	case base == "cargo.toml":
		return "Rust"
	case strings.HasSuffix(base, ".csproj"):
		return ".NET"
	}
	return ""
}

// depRule は依存ライブラリの名前から、つながっている部品を決める規則。
// exact は名前が一致したとき、contains は名前に含まれるときに当てはまる。どちらも小文字で比べる。
type depRule struct {
	key, label, kind string
	exact            []string
	contains         []string
}

// webRule は Web のフレームワーク。当てはまれば、そのアプリは外部からのアクセスを受けるとみなす。
var webRule = depRule{
	exact: []string{
		"express", "fastify", "koa", "next", "nuxt", "flask", "django", "fastapi", "starlette", "tornado", "aiohttp",
		"uvicorn", "gunicorn", "rails", "sinatra", "axum",
	},
	contains: []string{
		"@nestjs/core", "@hapi/hapi", "gin-gonic/gin", "labstack/echo", "go-chi/chi", "gofiber/fiber", "gorilla/mux",
		"spring-boot-starter-web", "laravel/framework", "microsoft.aspnetcore", "actix-web",
	},
}

var depRules = []depRule{
	{key: "postgresql", label: "PostgreSQL", kind: kindDB,
		exact:    []string{"pg", "postgres", "postgresql", "psycopg", "psycopg2", "psycopg2-binary", "asyncpg", "npgsql"},
		contains: []string{"lib/pq", "jackc/pgx", "org.postgresql", "pg-promise"}},
	{key: "mysql", label: "MySQL", kind: kindDB,
		exact:    []string{"mysql", "mysql2", "pymysql", "mysqlclient", "mysql-connector-python", "mysql-connector-java", "mysql-connector-j"},
		contains: []string{"go-sql-driver/mysql"}},
	{key: "mongodb", label: "MongoDB", kind: kindDB,
		exact:    []string{"mongodb", "mongoose", "pymongo", "motor", "mongoid"},
		contains: []string{"mongo-driver", "mongodb-driver", "spring-boot-starter-data-mongodb"}},
	{key: "sqlite", label: "SQLite（ファイル）", kind: kindDB,
		exact:    []string{"sqlite", "sqlite3", "better-sqlite3", "aiosqlite", "rusqlite"},
		contains: []string{"mattn/go-sqlite3", "modernc.org/sqlite", "sqlite-jdbc", "microsoft.data.sqlite"}},
	{key: "elasticsearch", label: "Elasticsearch / OpenSearch", kind: kindDB,
		contains: []string{"elasticsearch", "opensearch"}},
	{key: "redis", label: "Redis", kind: kindCache,
		exact:    []string{"redis", "ioredis", "aioredis", "jedis", "lettuce-core"},
		contains: []string{"go-redis", "redigo", "stackexchange.redis", "spring-boot-starter-data-redis"}},
	{key: "kafka", label: "Kafka", kind: kindQueue,
		exact:    []string{"kafkajs", "kafka-python", "confluent-kafka", "kafka-clients"},
		contains: []string{"segmentio/kafka-go", "ibm/sarama", "shopify/sarama", "spring-kafka"}},
	{key: "rabbitmq", label: "RabbitMQ", kind: kindQueue,
		exact:    []string{"amqplib", "pika"},
		contains: []string{"rabbitmq/amqp091-go", "streadway/amqp", "spring-boot-starter-amqp", "rabbitmq.client"}},
	{key: "aws", label: "AWS のサービス", kind: kindExternal,
		exact:    []string{"boto3", "botocore", "aws-sdk"},
		contains: []string{"@aws-sdk/", "aws/aws-sdk-go", "software.amazon.awssdk", "awssdk."}},
	{key: "gcp", label: "Google Cloud のサービス", kind: kindExternal,
		contains: []string{"cloud.google.com/go", "@google-cloud/", "google-cloud-"}},
	{key: "azure", label: "Azure のサービス", kind: kindExternal,
		contains: []string{"@azure/", "azure-sdk-for-go", "com.azure"}},
	{key: "ai", label: "外部の AI API", kind: kindExternal,
		exact:    []string{"openai", "anthropic"},
		contains: []string{"@anthropic-ai/", "sashabaranov/go-openai", "anthropic-sdk"}},
	{key: "stripe", label: "Stripe", kind: kindExternal,
		exact:    []string{"stripe"},
		contains: []string{"stripe-go", "stripe-java", "stripe.net"}},
}

var depTokenRe = regexp.MustCompile(`[a-z0-9_@./-]+`)

func (r depRule) match(tokens map[string]bool) bool {
	for _, e := range r.exact {
		if tokens[e] {
			return true
		}
	}
	for t := range tokens {
		for _, c := range r.contains {
			if strings.Contains(t, c) {
				return true
			}
		}
	}
	return false
}

// addSource は依存関係のファイルから、アプリと、使っている DB や外部のサービスを拾う。
// 依存ライブラリの名前から決まった規則で推定するだけで、ソースコードは解釈しない。
func addSource(g *graph, t *tree, read func(string) (string, bool)) {
	files := t.deps
	if len(files) > maxDepFiles {
		files = files[:maxDepFiles]
	}
	for _, p := range files {
		body, ok := read(p)
		if !ok {
			continue
		}
		tokens := map[string]bool{}
		for _, tok := range depTokenRe.FindAllString(strings.ToLower(body), -1) {
			tokens[tok] = true
		}
		dir := path.Dir(p)
		// 先頭の階層はアップロードの単位（u<ID>）なので、呼び名からは除く。
		_, label, _ := strings.Cut(dir, "/")
		if label == "" {
			label = "アプリ"
		}
		eco := depEcosystem(strings.ToLower(path.Base(p)))
		app := g.add("app:"+dir+":"+eco, label, eco, kindApp)
		if app < 0 {
			continue
		}
		if webRule.match(tokens) {
			g.link(g.user(), app, "")
		}
		for _, r := range depRules {
			if r.match(tokens) {
				g.link(app, g.add("dep:"+r.key, r.label, "", r.kind), "")
			}
		}
	}
}
