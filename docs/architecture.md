# vulnora の構成

2026-11-28 時点のコードをもとに書いている。使い方は `docs/usage.md` にある。この文書は「どんなアプリで、何を使って、どうつながっているか」を一通りつかむためのもの。

## どんなアプリか

リポジトリのソースコードを取り込み、ボタン1つで4種類の脆弱性スキャン（SAST、SCA、IaC、Secrets）をかけて、見つかった問題を修正の優先度順に画面で見せる。①ローカル（自分の PC で1人）と②セルフホスト（自分のサーバーで複数人）の2つの形で動き、どちらもログインが要る。できることの一覧は [usage.md](usage.md) にある。

扱うのは顧客から預かった非公開のコードなので、設計の軸は「コードを利用者が決めた範囲（①は PC、②はサーバー）の外に出さない」と「アプリ自体が攻撃の入口にならない」の2つ。以降の構成の多くは、この2つから決まっている。

## 全体の構成

アプリ本体は Go の単一バイナリで、画面（React のビルド成果物）もこの中に埋め込んである。スキャンツールは本体に同梱せず、Docker のコンテナとして毎回起動して使い捨てる。

```mermaid
flowchart LR
    subgraph PC["利用者の PC"]
        B["ブラウザ<br/>http://127.0.0.1:8765"]

        subgraph APP["vulnora（Go の単一バイナリ）"]
            WEB["画面<br/>React（embed で埋め込み）"]
            API["API<br/>net/http + 認証ミドルウェア"]
            SW["スキャンのワーカー<br/>同時実行1"]
            AW["AI 解析のワーカー<br/>同時実行1"]
        end

        DB[("PostgreSQL<br/>Docker Compose に同梱")]

        subgraph DATA["データ保存先 ~/.vulnora/"]
            WS["ワークスペース<br/>アップロード、展開済みソース、生出力"]
        end

        subgraph DOCKER["Docker"]
            T1["Semgrep"]
            T2["Trivy"]
            T3["Checkov"]
            T4["Gitleaks"]
        end

        LLM["ローカル LLM<br/>Ollama など（OpenAI 互換 API）"]
    end

    EXT["外部 AI<br/>OpenAI、Anthropic"]

    B -->|"Cookie のセッション"| API
    B --> WEB
    API --> DB
    API --> WS
    SW -->|"docker create / start"| DOCKER
    DOCKER -->|"読み取り専用でソースを読む<br/>結果を JSON で書く"| WS
    SW --> DB
    AW -->|"127.0.0.1 だけ"| LLM
    AW -.->|"管理者が有効にし、<br/>利用者が確認したものだけ"| EXT
    AW --> DB
```

図は①ローカル。②セルフホストでは、ブラウザとの間にリバースプロキシが入る（下の「セルフホスト」）。ポイントは3つある。

- ①の待ち受けは `127.0.0.1` だけで、同じネットワークのほかの端末からは接続できない。DB（PostgreSQL）は Docker Compose に同梱し、ホストには公開せず、アプリとの間の内部ネットワークにだけつなぐ
- スキャン用のコンテナは `--network none` で動くので、スキャン中はどこにも通信できない
- 外部と通信するのは、利用者が明示的に行う次の2つだけ。`vulnora update-db`（ツールのイメージ、Trivy の脆弱性 DB、EPSS と KEV の公開データを取りに行く。検出結果や CVE 番号は送らない。①②とも CLI からだけ実行し、画面と API からは実行できない）、外部 AI への送信（既定は無効。下の「外部 AI への送信」）。Git の URL からの取り込みは、攻撃面を減らすため削除した

## 使っている技術

### アプリ本体

| 区分 | 使っているもの | 版 | 選んだ理由 |
| --- | --- | --- | --- |
| バックエンドの言語 | Go | 1.27.3 | 単一バイナリで3OSに配れる。子プロセスのタイムアウトやキャンセルを書きやすい |
| HTTP サーバー | 標準の `net/http` | Go に同梱 | Go 1.22 以降はメソッドとパスパラメータのルーティングが標準でできるので、フレームワークを足していない |
| DB | PostgreSQL（ドライバは `github.com/jackc/pgx/v5`） | 18.6、v5.12.0 | 2026-11-16 に SQLite をやめて PostgreSQL だけにした。SQLite と2本立てで、マイグレーションとテストを両方に保つ手間を省くため。ドライバは cgo 不要の純 Go 実装なのでクロスコンパイルが楽 |
| DB アクセス | `database/sql` を直接使う | Go に同梱 | ORM は使わず、プレースホルダ付きの SQL を書く |
| ログ | `log/slog` | Go に同梱 | リクエスト ID とスキャン実行 ID を付ける。外部の監視サービスには送らない |
| フロントエンドの言語 | TypeScript | 7.0.2 | 検出結果の絞り込みや詳細表示など、画面の状態が多い |
| UI ライブラリ | React | 19.3.0 | 画面は5つとログインだけなので、ルーティングライブラリも状態管理ライブラリも入れていない |
| 図の描画 | Mermaid | 12.3.0 | システム構成図を画面で図として表示する。大きいので、図を表示するときにだけ読み込む |
| ビルドツール | Vite | 8.3.3 | 静的ファイルを `backend/internal/web/dist/app/` に出力し、Go の `embed` でバイナリに埋め込む |
| ビルド時のランタイム | Node.js | 24.21.0 | 画面のビルドにだけ使う。実行時には要らない |
| 画面のリンターとフォーマッター | Biome | 2.6.5 | `frontend/biome.jsonc`。typescript-eslint が TypeScript 7 に対応していないため |
| 画面のテスト | Vitest、Testing Library、jsdom | 5.1.0 | 関数と、ログイン、ロールによる出し分け、取り込んだ内容を HTML にしないことを試す |

依存を増やすと、そのぶん供給網の攻撃面が増えるため、直接の依存は次に絞っている。

| 依存 | 何のためか |
| --- | --- |
| `github.com/jackc/pgx/v5` | DB（PostgreSQL） |
| `golang.org/x/crypto` | パスワードの Argon2id |
| `rsc.io/qr` | 多要素認証の登録の QR コード |
| `golang.org/x/term` | `set-token` で、貼り付けたトークンを端末に表示せずに読む |
| `github.com/zalando/go-keyring` | OS の資格情報ストア |
| React、React DOM、Mermaid | 画面の実行時の依存。Mermaid は構成図の表示のためで、間接の依存が多い（D3、KaTeX、DOMPurify など）。ライセンスの都合で elkjs は成果物から外している |

外部 AI のプロバイダは SDK を入れず、標準の HTTP クライアントで書いている。

### スキャンツール

4つとも公式のコンテナイメージを使い、digest で版を固定している（`backend/internal/scan/images.json`）。公開から7日以上たった版だけを採用する決まり。スキャンツールのほかに、レポートを PDF に変換する Marp CLI（4.5.1）のイメージも同じ決まりで固定している。

| 種別 | ツール | 版 | 何を見るか | 主な指定 |
| --- | --- | --- | --- | --- |
| SAST | Semgrep | 1.179.0 | ソースコードの危ない書き方 | 同梱の最小ルール（`rules/semgrep/vulnora.yaml`）だけを使い、レジストリからは取らない |
| SCA | Trivy | 0.75.0 | 依存ライブラリの既知の脆弱性（CVE） | `--offline-scan`。脆弱性 DB は `update-db` で事前に取得したものを使う |
| IaC | Checkov | 3.3.23 | Terraform、Kubernetes、Dockerfile、GitHub Actions などの設定ミス | 外部コマンドを動かす helm、kustomize は対象から外す |
| Secrets | Gitleaks | 8.30.1 | コードに書かれた API キーやパスワード | `--redact` で、生出力にもシークレットの値を残さない |

SAST は、Semgrep のフォークである Opengrep への移行を今後検討する。2026-11-11 の PoC では、同じルールで検出結果が一致したが、公式のコンテナイメージが無いため当面は見送った。

どのツールにも、テレメトリー、バージョン確認、結果のアップロードを止めるオプションを付けている。コンテナがそもそも通信できない状態でも、ツール側でも止めておくという二重の構えにしている。ツールごとの指定は `backend/internal/scan/tools.go` が正。

### AI 解析

| 項目 | 内容 |
| --- | --- |
| 接続先 | OpenAI 互換 API を持つローカル LLM（Ollama、llama.cpp server、LM Studio）。既定は `http://127.0.0.1:11434/v1` |
| 検証したモデル | gemma4:e4b（検証機で1件あたり約85秒） |
| 接続先の制限 | `127.0.0.1`、`localhost`、`::1` だけ。Docker で動かすときだけ `host.docker.internal` も許す。接続の直前にも、名前解決した後の IP がループバックかを確かめる |
| 使えないモデル | Ollama のクラウドモデル（ollama.com で動くもの）。名前（タグが `cloud` か `-cloud` で終わる）と、Ollama の `POST /api/show` の `remote_host`・`remote_model` で見つけ、設定の保存、モデルの一覧、解析・判定・画像の読み取りの直前で止める（`internal/ai/cloud.go`） |
| 優先度の判定 | 判定用のモデル（Ollama の `nimble`。9B、Q8_0）。文章を生成せず、選択肢から選んで確率を返すモデルで、Chat Completions では呼べない。Ollama の判定用の API（`POST /v1/systemone`）で、解析と同じ接続先に問い合わせる。検証機で1件あたり約16秒（構成図と検出結果で約3,600トークン） |
| 構成図の画像の読み取り | 画像を読めるモデル（既定は `qwen3.5:9b`。設定で解析用とは別に選ぶ）。解析と同じ接続先に、Chat Completions で画像を添えて問い合わせる。部品、囲み、矢印を JSON スキーマで答えさせ、考える過程は `reasoning_effort: "none"` で切る（切らないと、出力の上限を考える過程で使い切って答えが空になるモデルがあった）。検証機で1枚あたり約70〜110秒 |
| 外部の AI | OpenAI（Chat Completions）と Anthropic（Messages）。既定は無効。Amazon Bedrock は保留。プロバイダの違いは `ai.Provider` インターフェースの裏に隠してある。下の「外部 AI への送信」 |

### 開発と配布

| 区分 | 使っているもの | 版 |
| --- | --- | --- |
| リント | golangci-lint（`backend/.golangci.yml`） | v2.14.0 |
| テスト | `go test`（テーブル駆動。DB を使うテストは `infra/compose.test.yaml` のテスト専用の PostgreSQL で、テストごとに schema を分ける） | Go に同梱 |
| アプリのコンテナイメージ | distroless（`gcr.io/distroless/static-debian12:nonroot`） | digest 固定 |
| コンテナからの Docker 操作 | docker CLI（静的リンクのバイナリだけを取り出して同梱）。ライセンスの一覧は、同じ版の docker/cli のソースから作る | 29.9.2 |
| Docker API の中継 | tecnativa/docker-socket-proxy | v0.5.0 |

| 区分 | 仕組み |
| --- | --- |
| CI | `ci.yml`は 2026-11-11 から止めている。週1回の脆弱性検査は `vuln.yml`。PR の前のチェックと CI の詳細は [CONTRIBUTING.md](../CONTRIBUTING.md) |
| リリース | `release.yml`がタグの push でだけ動く。`infra/Dockerfile` の `dist` ステージで、3つの OS の amd64 と arm64 をクロスコンパイルし、`SHA256SUMS` と第三者のライセンスの一覧（`backend/cmd/notices` が作る `THIRD_PARTY_NOTICES.md`）を付ける。コンテナイメージ（amd64 と arm64）も Go のクロスコンパイルで作る。`SHA256SUMS` とイメージに cosign の鍵を持たない方式で署名し、GitHub Releases は下書きで作る |
| 版 | `-X main.version` で埋め込み、`vulnora version` で表示する |
| 画面のチェック | コンテナでのチェックの `webcheck` ステージで動く。リリースとイメージのビルドでは動かさない |

## 処理の流れ

### アップロードからスキャンまで

```mermaid
sequenceDiagram
    actor U as 利用者
    participant API as API
    participant UP as upload
    participant SC as スキャンのワーカー
    participant D as Docker
    participant DB as PostgreSQL

    U->>API: ファイルをアップロード（最大2GB）
    API->>UP: 検証して保存
    UP->>UP: 拡張子と中身を確認、SHA-256 を計算
    UP->>UP: 一時ディレクトリに展開（危ないパスやリンクは捨てる）
    UP->>DB: uploads に記録
    U->>API: スキャンを実行
    API->>DB: scan_runs と scan_tasks を queued で作る
    SC->>DB: 次の queued を取り出して running に
    loop Semgrep、Trivy、Gitleaks、Checkov の順
        SC->>D: --network none、読み取り専用でコンテナを作って起動
        D-->>SC: 結果の JSON をワークスペースに書く
        SC->>SC: ツールごとの形式を共通の形に正規化し、優先度を付ける
        SC->>DB: findings に保存
    end
    SC->>DB: succeeded / partial / failed で終了
    U->>API: 検出結果を見る（優先度順）
```

スキャン1回の状態は `queued` → `running` → `succeeded`（全ツール成功）、`partial`（一部失敗）、`failed`（全滅、または中断）と進む。アプリを再起動したときに `running` のまま残っていたスキャンは、`failed`（理由: 中断）にする。

`partial` と `failed` のスキャンは、失敗したツールだけをやり直せる。再実行を受け付けると、失敗したタスクとスキャンを `queued` に戻し、ワーカーは成功済みのタスクを飛ばして残りだけを動かす。成功したツールの検出結果は作り直さないので、ID もステータスも変わらない。スキャンには対象にしたアップロードの並び（`source_key`）を記録してあり、再実行のときに今のソースと違っていれば断る。1つのスキャンに、違うソースの結果を混ぜないためである。タスクには何回目の実行か（`attempt`）を残す。自動ではやり直さない。

コンテナ1つあたりの上限は CPU 2、メモリ 4GB、プロセス数 1024、30分。基準機（4コア、メモリ16GB）でほかの作業を止めない程度にしてある。

### スキャンの条件

プロジェクトごとに、スキャンするパス（対象と除外の glob）と動かすツールを絞れる（`internal/scanscope`、`internal/scan/scoped.go`）。

- 条件は `projects.scan_scope`（JSON）に置く。スキャンを受け付けたときに `scan_runs.scope` へ写し、照合に使う正規表現も `scope_include_re`・`scope_exclude_re` に写す。あとで条件を変えても、実行中のスキャンと、その再実行・再照合には効かない
- 条件のあるスキャンは、条件に合う通常のファイルだけを `projects/<id>/scoped/<runID>/` にハードリンクで並べ（作れなければコピー）、その木をツールに渡す。たどる処理は `os.Root` の中で行い、シンボリックリンクはたどらない。パスは条件がないときと同じ（`u1/app.py`）なので、fingerprint も変わらない
- Secrets は外せない（AI に渡すコードのシークレットを伏せるのにも使うため）。合うファイルが1つもなければ、スキャンを失敗にする
- 前回との比較は、両方の条件の中にある検出だけを比べる。判定は DB の SQL で、ファイルを選んだときと同じ正規表現を使う。条件の外になった前回の検出は「解消」にせず「対象外」として数える

### 優先度の決め方

優先度は、次の規則で決めている（`backend/internal/scan/normalize.go`）。表記は 2026-11-12 に P1〜P4 から P0〜P3 に変えた。DB にも 0〜3 で保存し、0 が最優先。

| 優先度 | 条件 |
| --- | --- |
| P0 | 重大度が Critical、または Secrets の検出 |
| P1 | 重大度が High |
| P2 | 重大度が Medium |
| P3 | Low、Info、Unknown |

Secrets を重大度にかかわらず P0 にしているのは、漏れた認証情報はコードを直すだけでは済まず、すぐに無効化と再発行が要るため。

### EPSS・KEV による加点

CVE 番号を持つ検出（実際には Trivy の SCA）は、上の規則で決めた優先度を、実際の悪用の状況で上げる（`backend/internal/intel`）。

| データ | 中身 | 加点 |
| --- | --- | --- |
| KEV | CISA が公開する、悪用が確認された脆弱性の一覧 | 載っていれば重大度にかかわらず P0 |
| EPSS | FIRST が公開する、30日以内に悪用される確率の予測（0〜1） | 閾値（既定 0.1。設定の画面で変えられる）以上なら1段階上げる。P0 が上限 |

- データは `update-db` のときにだけ取得して `intel/` に置く。スキャンのときはそのファイルを読むだけで、通信しない
- 取得元はコードで固定している。リダイレクトは同じホストの HTTPS にだけ進み、サイズの上限とタイムアウトを付け、中身を検証してから前のデータと置き換える
- 優先度はスキャンの時点のデータで決め、検出結果に EPSS、KEV、上げた理由を残す。使ったデータの版と閾値はスキャンに残す。あとでデータや閾値を変えても、過去のスキャン結果は変わらない
- データを取得していない、または読めないときは、加点せずにスキャンを続ける。画面とレポートに、加点していないことを出す

利用者が優先度を変えたときは、理由を必須にして `finding_tracks` に保存し、ツールの判定より優先して表示する。

### ステータスと再スキャンでの引き継ぎ

`findings` はスキャンのたびに作り直すので、ステータス、理由、メモ、対応期限、優先度の変更は、「同じ検出」を表す識別子（fingerprint）ごとに `finding_tracks` に持たせる。再スキャンで同じ fingerprint の検出が出れば、そのまま引き継がれる（`backend/internal/scan/fingerprint.go`）。

| 種別 | fingerprint に使うもの |
| --- | --- |
| SCA | ツール、ルール（CVE など）、パッケージ名、マニフェストのファイル。版は使わないので、版を上げても脆弱なままなら同じ検出になる |
| それ以外 | ツール、ルール、ファイル、該当行の内容。行番号は使わないので、上に行を足しても同じ検出になる |

- ファイルのパスからはアップロードごとのディレクトリ（`u<アップロードID>/`）を外す。新しい版を上げ直しても同じファイルとして扱うため
- 値は鍵付きハッシュ（HMAC-SHA256）。Secrets の該当行にはシークレットの値が含まれるため、DB の値から元の行を割り出せないようにしている。鍵はデータ保存先の `fingerprint-key`
- 例外と誤検出は理由が無いと保存できない。例外の有効期限を過ぎると、起動時と検出結果の一覧を開いたときに未対応へ戻し、変更履歴に「自動」として残す
- 変更履歴は `finding_events` に追記だけする。監査ログには変えた項目名と新しいステータスだけを残し、理由やメモの本文は入れない（顧客の情報を含みうるため）
- 前回のスキャンにあって今回のスキャンに無い検出は、検出結果の画面に「前回から消えた検出」として出す
- 前回のスキャンに無かった検出には「新規」の印を付け、新規だけに絞り込めるようにする。前回そのツールが失敗していたら、新規かどうか分からないので印を付けない。比べる前回は、どちらも同じプロジェクトの直前の成功または一部失敗のスキャン

### ローカル LLM の解析

利用者が検出結果の詳細で「AI で解析」を押すか、一覧の上で「AI で一括解析」（優先度で絞る）を押すと、AI 解析のワーカーが1件ずつ処理する。スキャンのワーカーとは別なので、スキャン中でも解析できる。

AI に渡すのは、検出結果の項目と、検出行の前後30行だけ（SCA はコードなし）。Secrets の検出行は行ごと伏せ、ほかの行もシークレットらしい値を `[MASKED]` に置き換えてから渡す。システム指示と解析対象のデータは別のメッセージに分け、コードの中に書かれた指示で AI の振る舞いが変わりにくいようにしている。

利用者が「AI 解析に使う」を付けた文書があれば、検出結果に関係する箇所も渡す（`internal/ai/docs.go`）。

- 選び方: 文書を見出しか段落で区切り、検出結果のパス、パッケージ、CVE、ルールとタイトルの語、検出行と3行前までの識別子と一致した語の重みで点を付ける。埋め込みや外部の検索は使わない
- 量: 点の高い箇所から合計 3,000 字、6箇所まで。検証機の Ollama の文脈の長さ（8,192 トークン。下の表）から決めた
- 指示の扱い: 箇所は JSON のデータの中に入れ、文書の中の指示に従わないことを、コードで固定した前置きに書く
- 記録: 渡した箇所（文書、見出し、行の範囲）は `ai_analyses.document_refs` に残し、本文は残さない

入力の大きさは、モデルごとに次のように防ぐ。

| 呼び先 | 上限を超えたときの振る舞い | 防ぎ方 |
| --- | --- | --- |
| 解析（Chat Completions） | Ollama は、実行時の文脈の長さを超えた入力をエラーにせず黙って切り捨てる。上限はモデルを読み込むたびにメモリに合わせて決まり（検証機では 8,192 か 16,384 トークン）、OpenAI 互換 API からは指定も取得もできない | 小さいほうの 8,192 トークンを前提に二段で防ぐ（`internal/ai/budget.go`）。送る前に、文字の種類ごとの重みでトークン数を多めに見積もり、出力の上限（2,560 トークン）と余裕を引いた量を超えるなら、コードの前後を半分 → 文書を外す → 前後5行 → 検出行だけ、と縮める。それでも収まらなければ失敗にする。応答の入力と出力の合計が上限に届いていたら、切り捨ての疑いとして失敗にし、保存しない |
| 優先度の判定（`POST /v1/systemone`） | 切り捨てず、すぐに HTTP 400 を返す（検証機で測った上限は 8,448 トークン） | 見積もりや縮める処理は入れず、構成図が大きすぎることをトークン数つきで伝える（`internal/ai/decision.go`）。応答の本文はそのまま見せない |

AI の出力は JSON スキーマで形を固定し、形が合わないものは表示しない。AI が根拠として挙げたファイルと行も、AI に渡した範囲に実在するものだけを残す。解析結果は `ai_analyses` に「提案」として保存するだけで、検出結果の優先度やステータスを AI が書き換えることはない。

### 解析と判定の中止

待機中と実行中の解析・判定は、検出結果の詳細の「中止」か、一覧の上の「残りを中止」（スキャン単位）で止められる（`internal/ai/cancel.go`）。止めたものの状態は `canceled` になり、もう一度解析・判定を受け付ける。

- 待機中のものは DB の状態を変えるだけで、ワーカーは始めない（`StartAnalysis` と `StartJudgement` は待機中のものしか実行中にしない）
- 実行中のものは、DB の状態を変えてから、ワーカーがローカル LLM に送っている要求を打ち切る。ワーカーの結果と失敗の書き込みは状態を条件にしているので、止めたものに後から結果が入ることはない
- 外部 AI は、送る前に止めたら送らず、送信ログを「送る前に止めた」（`failed`）にする。1日の回数にも数えない。送ったあとに止めたら、応答を待たずに打ち切り、送信ログは「送った」（`sent`）のまま理由を残す。内容は外に出ているので、回数にも数える
- 構成図の画像の読み取りは HTTP の要求の中で動くので、画面が要求を取り消すと、サーバーもローカル LLM への問い合わせを止める

### 外部 AI への送信

外部 API は `internal/ai/external.go` の経路（プレビュー → 本人の確認 → ワーカーの送信）からだけ呼ぶ。

```mermaid
sequenceDiagram
    actor U as 利用者（メンバー以上）
    participant API as API
    participant X as ai（external.go）
    participant FS as ワークスペース
    participant P as OpenAI / Anthropic

    U->>API: 外部 AI に送る（検出結果1件）
    API->>X: プレビューを作る
    X->>X: 有効か、区分と送信レベル、上限を確かめ、<br/>送信レベルの範囲でシークレットを伏せた内容を組み立てる
    X->>FS: 送る内容を ai-transmissions/ に保存（DB には SHA-256 だけ）
    X-->>U: プレビュー（15分で失効）
    U->>API: 確認（本人、画面のセッションだけ）
    API->>X: 上限を確かめ直して送信待ちに
    X->>X: 送る直前に、設定、上限、スキャンの実行中でないかを確かめ直し、<br/>保存した内容の SHA-256 を確かめる
    X->>P: 保存した内容をそのまま送る（リダイレクトに進まない）
    P-->>X: JSON スキーマで縛った応答
    X->>X: ローカル LLM と同じ検証をして ai_analyses に提案として保存
```

- 外部送信の有効・無効（既定は無効）、プロバイダとモデル、上限は settings に、API キーは `credential.Store`（参照キー `ai-api-key:{provider}`。①は OS の資格情報ストア、②は `credentials` に暗号化して置く）に置く。変えられるのは管理者だけ
- プロジェクトごとの機密区分（C0〜C3）と送信レベル（none、metadata、snippet、full）は `projects` に持ち、既定は C3・none。区分ごとの上限は `store.LevelAllowed` が決める
- 上限（`internal/ai/limits.go`）は、1回あたりのトークン数（入力の見積もりと出力の合計。出力の上限を残りに絞る）と、1日の回数（サーバーの日付。送信待ちと失敗も数える）。プレビュー、確認、送る直前の3回確かめる
- 送信ログは `ai_transmissions`。送る内容は DB に置かない。スキャンの保存件数（20 件）を超えて古いスキャンを消しても、送信ログは残す。プロジェクトを消すと、どちらも消える
- エラーの応答の本文は、API キーや送った内容を含みうるので、利用者にもログにも出さない。状態コードから決めた理由だけを見せる

## バックエンドのパッケージ

`backend/` の中は、入口の `cmd/vulnora/` と、機能ごとの `internal/` パッケージに分かれている。

| パッケージ | 役割 |
| --- | --- |
| `cmd/vulnora` | 入口。`serve`（既定）、`update-db`、`setup-url`、`reset-password`、`set-token`、`rotate-secret-key`、`version` と、CLI のサブコマンド（`projects`、`scan`、`recheck`、`status`、`retry`、`report`） |
| `cmd/notices` | 配布物に入れる第三者のライセンスの一覧（`THIRD_PARTY_NOTICES.md`。Go の標準ライブラリを含む）を作る。`-dockercli` を付けると、イメージに同梱する docker CLI の一覧（`THIRD_PARTY_NOTICES-docker-cli.md`）を作り、バイナリとソースの版とコミットを突き合わせる |
| `internal/cli` | 起動中のサーバーの API を呼ぶコマンド。DB もスキャンも直接は扱わない。接続先は 127.0.0.1 だけで、API トークンを Authorization ヘッダーで送る |
| `internal/server` | API のルーティング、ハンドラ、認証や Host・Origin を確かめるミドルウェア |
| `internal/auth` | ログインの部品。パスワードのハッシュ化（Argon2id）と決まり、失敗が続いたときの待ち時間、セッションと API トークンの値、最初のアカウント用の1回限りのコード |
| `internal/upload` | アップロードの検証、保存、アーカイブの展開 |
| `internal/credential` | 秘密情報（外部 AI の API キー）の保存。①は OS の資格情報ストア（Windows 資格情報マネージャー、macOS のキーチェーン、Linux の Secret Service）、②はサーバーの鍵で暗号化して DB（`sealed.go`） |
| `internal/scan` | ツールの定義、コンテナの起動、出力の正規化、優先度、SBOM の作成と再照合（SCA は「SBOM を作る → SBOM を脆弱性 DB と照合する」の2段階で、再照合は2段階目だけを動かす）、EPSS・KEV による加点（`boost.go`）、`update-db`、`update-db` で取得したデータの古さとイメージの有無（`datastatus.go`）、レポートの PDF への変換（`pdf.go`） |
| `internal/scanscope` | スキャンの条件（パスのパターンと動かすツール）の検証、保存の形、照合。`server`、`scan`、`report` から呼び、ほかの `internal` パッケージに依存しない |
| `internal/intel` | EPSS と KEV のデータの取得（`update-db` のときだけ）、読み込み、加点の規則 |
| `internal/ai` | プロバイダ、接続先の検証、AI への入力の組み立てとマスク、出力の検証。外部 AI への送信の経路、上限、OpenAI と Anthropic（`external*.go`、`limits.go`） |
| `internal/report` | Marp 形式の Markdown レポートの組み立てとエスケープ、テーマの CSS |
| `internal/diagram` | システム構成図（Mermaid）の用意。リポジトリにある図の探索、アップロードの検証、IaC とソースからの作成 |
| `internal/secretmask` | 認証情報らしい値を伏せる規則（形式の一覧とキー名への代入）。`ai` と `diagram` が、AI への入力と構成図のラベルを切り詰める前に使う |
| `internal/document` | 登録する文書（.md、.txt）の検証。拡張子と内容を確かめ、ファイル名からディレクトリを除く |
| `internal/store` | DB（PostgreSQL）へのアクセスとマイグレーション |
| `internal/workspace` | データ保存先のディレクトリ構成と権限 |
| `internal/config` | 設定ファイルの読み込み |
| `internal/web` | 画面のビルド成果物の埋め込み |

依存の向きは `server` → `ai`、`scan`、`upload` → `store`、`workspace` の一方向で、`store` と `workspace` はほかの `internal` パッケージに依存しない。`document`、`credential`、`secretmask` もほかの `internal` パッケージに依存しない（`document` と `credential` は `server` から、`secretmask` は `ai` と `diagram` から呼ぶ）。`diagram` は `secretmask` だけに依存し、`server` と `ai` から呼ぶ。

## 画面と API

画面は5つとログインで、URL のハッシュで切り替える（`frontend/src/App.tsx`）。プロジェクト詳細には目次を付けている（`Toc.tsx`）。設定は、左で選んだ項目だけを右に出す（`Settings.tsx`）。プロジェクト一覧、プロジェクト詳細、検出結果には、部品を順に案内するツアーがある（`Tour.tsx`）。ツアーとチェックリストを見たかどうかは、利用者の ID ごとにブラウザの localStorage に置き、サーバーには送らない（`prefs.ts`）。

| URL | 画面 | 主な部品 |
| --- | --- | --- |
| `#/` | プロジェクト一覧（目標日までの残り日数、はじめての監査のチェックリスト） | `ProjectList.tsx`、`Onboarding.tsx` |
| `#/projects/{id}` | プロジェクト詳細（目標日、アップロードと取り込み用のコマンド、システム構成図、文書、外部 AI への送信の区分と送信ログ、スキャンの実行と履歴） | `ProjectDetail.tsx`、`UploadCommands.tsx`、`Diagram.tsx`、`Documents.tsx`、`AIPolicy.tsx` |
| `#/scans/{id}` | 検出結果（複数選択の絞り込み、詳細、AI の提案、対応状況、前回との差分、レポートと SBOM の出力） | `Findings.tsx`、`AIAnalysis.tsx`、`ExternalAI.tsx`、`Judgement.tsx`、`Tracking.tsx` |
| `#/settings` | 設定（自分のパスワード、多要素認証、API トークン。管理者には、利用者の管理、EPSS の閾値、ローカル AI の接続先とモデル、外部 AI への送信と上限、プロンプトの編集） | `Settings.tsx`、`Account.tsx`、`Users.tsx`、`Totp.tsx`、`AIPolicy.tsx` |
| `#/help` | 使い方（作業別のガイドとよくある質問。画面用に書き下ろし、細かい仕様は `docs/usage.md` に任せる。ツアーとチェックリストを戻すボタン） | `Help.tsx` |
| なし | ログイン、最初のアカウントの作成、仮のパスワードからの変更（ログインしていないとき） | `App.tsx`、`Auth.tsx` |

API は `/api/` の下にある REST と JSON で、ルーティングは `backend/internal/server/server.go`、`ai.go`、`tracks.go` が正。

| 対象 | エンドポイント |
| --- | --- |
| プロジェクト | `GET /api/projects`、`POST /api/projects`、`GET /api/projects/{id}`、`PUT /api/projects/{id}`（名前と目標日）、`DELETE /api/projects/{id}` |
| アップロード | `GET /api/projects/{id}/uploads`、`POST /api/projects/{id}/uploads`（`?replace=true` で、取り込みに成功してから古い版を削除する）、`DELETE /api/projects/{id}/uploads/{uploadId}` |
| スキャン | `GET /api/projects/{id}/scans`、`POST /api/projects/{id}/scans`、`POST /api/projects/{id}/recheck`（コードを読み直さず、最も新しいスキャンの SBOM と脆弱性 DB の照合だけをやり直す）、`POST /api/scans/{id}/retry`（失敗したツールだけを再実行する）、`GET /api/scans/{id}`、`GET /api/scans/{id}/findings`（`category`、`priority`、`status` はカンマ区切りで複数の値を渡せる。同じ項目の中は OR、項目の間は AND） |
| スキャンの条件 | `GET /api/projects/{id}/scan-scope`、`PUT /api/projects/{id}/scan-scope`（メンバー以上） |
| スキャンのデータ | `GET /api/data-status`（`update-db` で取ったデータの取得日時と、イメージがそろっているか。外部とは通信しない） |
| 対応状況 | `GET /api/findings/{id}/track`、`PUT /api/findings/{id}/track`、`GET /api/scans/{id}/missing`、`GET /api/scans/{id}/diff`（新規と消えた検出の件数）。新規だけの一覧は `GET /api/scans/{id}/findings?change=new` |
| システム構成図 | `GET /api/projects/{id}/diagram`、`POST /api/projects/{id}/diagram`（`source` が `repo` なら候補の `key` で選び、`generate` なら IaC やソースから作成する）、`DELETE /api/projects/{id}/diagram`、`GET /api/projects/{id}/diagram/candidates`（リポジトリにある図の候補）、`POST /api/projects/{id}/diagram/upload`、`GET /api/projects/{id}/diagram/download`（Markdown）、`POST /api/projects/{id}/diagram/image`（画像から作成。読み取りが終わるまで応答しない）、`GET /api/projects/{id}/diagram/image`（元の画像。PNG） |
| 文書 | `GET /api/projects/{id}/documents`（本文を含めない一覧）、`POST /api/projects/{id}/documents`（multipart の `file`。.md か .txt）、`GET /api/projects/{id}/documents/{documentId}`（本文つき）、`PUT /api/projects/{id}/documents/{documentId}`（`useForAI` で AI 解析に使うかを切り替える）、`DELETE /api/projects/{id}/documents/{documentId}` |
| レポート | `GET /api/scans/{id}/report`（Marp 形式の Markdown。`?format=pdf` で、隔離したコンテナで変換した PDF。ファイル名はサーバーが決める）、`GET /api/scans/{id}/sbom`（スキャンが残した SBOM を CycloneDX の JSON のまま返す。`?format=spdx` で、隔離したコンテナの Trivy で変換した SPDX の JSON。無ければ 404） |
| 優先度の判定 | `GET /api/findings/{id}/judgements`、`POST /api/findings/{id}/judgements`、`POST /api/scans/{id}/judgements`（優先度で絞った一括）、`GET /api/scans/{id}/judgements/counts`、中止は `POST /api/findings/{id}/judgements/cancel` と `POST /api/scans/{id}/judgements/cancel`。検出結果の一覧は、最新の提案を `suggestedPriority` で返す |
| AI 解析 | `GET /api/findings/{id}/analyses`、`POST /api/findings/{id}/analyses`、`POST /api/scans/{id}/analyses`、`GET /api/scans/{id}/analyses/counts`、中止は `POST /api/findings/{id}/analyses/cancel` と `POST /api/scans/{id}/analyses/cancel` |
| 外部 AI | `POST /api/findings/{id}/external-previews`（プレビュー）、`POST /api/findings/{id}/external-previews/{transmissionId}/confirm`（確認。画面のセッションだけ）、`GET /api/projects/{id}/ai-transmissions`（送信ログ）、`PUT /api/projects/{id}/ai-policy`（区分と送信レベル。管理者だけ）、`GET`・`PUT /api/settings/ai/external`、`PUT /api/settings/ai/external/api-key`、`DELETE /api/settings/ai/external/api-key/{provider}`（API キーは画面のセッションだけ） |
| 設定・プロンプト | `GET`・`PUT /api/settings/priority`（EPSS の閾値）、`GET /api/settings/ai`、`PUT /api/settings/ai`、`GET /api/settings/ai/models`、`GET /api/prompts/{name}`、`POST /api/prompts/{name}` |
| ログイン | `GET /api/auth/status`（最初のアカウントが要るか）、`POST /api/auth/setup`（1回限りのコードで最初のアカウントを作る）、`POST /api/auth/login`、`POST /api/auth/logout`。この3つ目までは、ログインしていなくても呼べる |
| 利用者の管理（管理者だけ） | `GET /api/users`、`POST /api/users`（仮のパスワードを返す）、`PUT /api/users/{userId}`（ロールと停止）、`POST /api/users/{userId}/password`（パスワードの再設定。仮のパスワードを返す）、`DELETE /api/users/{userId}` |
| 多要素認証 | `POST /api/me/totp`（登録を始める。QR コードとキーを返す）、`POST /api/me/totp/confirm`（コードを確かめて有効にする。復旧コードを返す）、`POST /api/me/totp/disable`、`DELETE /api/users/{userId}/totp`（管理者による解除） |
| 自分のアカウント | `GET /api/me`、`PUT /api/me/password`、`GET /api/me/tokens`、`POST /api/me/tokens`（API トークンの発行。値を返すのはこのときだけ）、`DELETE /api/me/tokens/{tokenId}` |

一覧は offset と limit でページングし、既定100件、上限500件。エラーは `{"error":{"code","message","requestId"}}` の形で返し、内部の詳細は含めない。

## データ

### DB のテーブル

テーブル定義の正は `backend/internal/store/migrations/` の SQL で、起動時に未適用のものを自動で適用する。`0016_baseline.sql` は、SQLite を使っていたころの 0001〜0016 を1本にまとめた初期スキーマで、以後のマイグレーションは番号を続けて足す。

DB は PostgreSQL だけ（以前は SQLite にも対応していた）。接続先は、環境変数 `VULNORA_DATABASE_URL` か設定の `databaseURLFile` で渡す。store の SQL は SQLite と両方に対応していたころの書き方（プレースホルダは `?`、真偽は 0 / 1 の整数）のままで、ドライバの層（`internal/store/db.go`）が `?` を `$1, $2, ...` に、引数の `bool` を 0 / 1 に書き換える。store は `*sql.DB` をそのまま使うので、gosec の SQL インジェクションの検査が効く。追加した行の番号は `RETURNING id` で受け取る。接続は1本にして、書き込みを一列にしている。

| テーブル | 中身 |
| --- | --- |
| `projects` | プロジェクト。目標日（`target_date`）、外部 AI への送信の機密区分と送信レベル（`classification`、`send_level`）、スキャンの条件（`scan_scope`）を持つ |
| `uploads` | アップロードしたファイル（元の名前、保存名、サイズ、SHA-256、展開したファイル数）。前の版で Git の URL から取り込んだもの（取り込みは削除した）は種類が `git` で、元の名前に URL、ブランチ、コミットが入っている |
| `scan_runs` | スキャン1回分の状態。種類（全体のスキャンか、SBOM の再照合か）、再照合の元のスキャン、SBOM を残してあるか、受け付けたときのスキャンの条件と照合用の正規表現（`scope`、`scope_include_re`、`scope_exclude_re`）も持つ |
| `scan_tasks` | スキャン内のツールごとの状態（使ったイメージ、終了コード、検出数） |
| `findings` | 正規化した検出結果（種別、ルール ID、重大度、優先度、場所、パッケージと修正版、CVE、fingerprint） |
| `finding_tracks` | 同じ検出（fingerprint）ごとのステータス、理由、例外の有効期限、優先度の変更と理由、メモ、対応期限 |
| `finding_events` | `finding_tracks` の変更履歴（何を何から何に、いつ、理由、利用者か自動か）。追記だけ |
| `diagrams` | システム構成図（Mermaid のテキスト、入手元、推定かどうか、元の画像があるか、読み取りに使ったモデル）。プロジェクトごとに1つ。認証情報らしい値は、どの入手元でも保存の前に `diagram.Mask` で `MASKED` に伏せる（図の構文は壊さない）。作る図のラベルと、候補の一覧の応答も伏せる |
| `documents` | 登録した文書（元のファイル名、形式、伏せたあとの本文、伏せた箇所があるか、AI 解析に使うか、サイズ、SHA-256）。プロジェクトごとに複数 |
| `audit_logs` | 操作の記録。誰の操作か（利用者の番号）も残す。プロジェクトを消しても「消した」事実は残す |
| `organizations` | 組織。①②は既定の1つだけ。プロジェクトと利用者は組織に属する（`projects.organization_id`、`users.organization_id`）。利用者は1つの組織にだけ属し、利用者を追加すると、追加した管理者の組織に入る。組織を作る API と画面は無い |
| `users` | 利用者。ログインの ID（メールアドレス。列の名前は `username`）、パスワードの Argon2id のハッシュ、ロール、停止、パスワードの変更を求める印。多要素認証の、暗号化したキー、有効かどうか、最後に受け付けたコードの時間の区切り |
| `totp_recovery_codes` | 多要素認証の復旧コード。値の SHA-256 と、使った時刻 |
| `sessions` | ログイン中のセッション。Cookie の値の SHA-256、最後に使った時刻、期限 |
| `api_tokens` | 利用者ごとの API トークン。値の SHA-256、名前、最後に使った時刻、期限 |
| `settings` | 設定ファイルに置かない設定（AI の接続先、優先度の加点など）。認証情報は入れない。前の版の Git の取り込みの設定（`git.allowedHosts`、`git.tokens`）は、起動時に消す |
| `prompts` | AI のプロンプト。編集のたびに新しい版を追記し、古い版は消さない |
| `priority_judgements` | 構成図を考慮した優先度の判定（提案の優先度、該当する部品、外部公開、それぞれの確信度、使ったモデル、構成図が推定かどうか）。`findings` の優先度は変えない |
| `ai_analyses` | AI 解析の結果（ローカル LLM と外部 AI）。使ったプロンプトの版、モデル、トークン数、渡した文書の箇所も残す |
| `ai_transmissions` | 外部 AI への送信ログ。プロバイダ、モデル、区分と送信レベル、状態、送る内容の SHA-256 と大きさ、トークン数。送る内容そのものはワークスペースに置く |
| `credentials` | ②で、サーバーの鍵で暗号化した秘密情報（外部 AI の API キー）。①は使わない。前の版の Git のトークンは、起動時に消す |

シークレットの生の値はどのテーブルにも入れない。文書の本文は、AI 入力と同じ規則（`internal/ai/mask.go`）でシークレットらしい値を伏せてから保存する。規則は、決まった形式（主なサービスのキーとトークン、秘密鍵、URL の認証情報、Authorization ヘッダーの Bearer と Basic の値）と、キー名への代入だけで、エントロピーでは判定しない。規則に合わない形の値は伏せられないので、登録する前に利用者も確かめる。外部 AI に送る前のプレビューにも、このことを書いてある。

### データ保存先のファイル

既定は `~/.vulnora/` で、ディレクトリは `700`、ファイルは `600`（本人だけが読み書きできる権限）で作る。

```text
~/.vulnora/
  setup-code                          最初のアカウント用のコードのハッシュと期限（コードそのものは残さない）
  cli-token                           CLI が使う API トークン（vulnora set-token で保存したとき）
  secret-key                          多要素認証のキーを暗号化して DB に置くための鍵（バックアップに含める）
  fingerprint-key                     検出結果の識別子（鍵付きハッシュ）の鍵
  rules/                              同梱ルール（起動のたびに上書きする）
  trivy-cache/                        Trivy の脆弱性 DB（update-db で取得）
  intel/                              EPSS と KEV のデータ（update-db で取得）
  projects/<id>/uploads/              アップロードしたファイル（保存名はサーバーが付ける）
  projects/<id>/source/u<uploadID>/   展開したスキャン対象
  projects/<id>/runs/<runID>/         ツールの生出力。trivy/sbom.cdx.json は依存ライブラリの一覧（SBOM）
  projects/<id>/scoped/<runID>/       条件のあるスキャンで、条件に合うファイルだけを並べた木（ハードリンク）。スキャンが終わるときと起動時に消す
  projects/<id>/ai-transmissions/     外部 AI に送る内容（プレビューのときに保存し、そのまま送る）
  projects/<id>/tmp/                  一時ファイル（OS の共有一時ディレクトリは使わない）
```

プロジェクトは自動では消さない。スキャンは、プロジェクトごとに新しい 20 件まで残す。スキャンが終わると、`scan.Scanner.prune` が、それより古いスキャンの行（検出結果と、それに付く AI の解析と判定は CASCADE で一緒に消える）と `runs/<runID>/` を消し、監査ログ（`scan.prune`）に件数とスキャンの番号だけを残す。対応状況（`finding_tracks`）と外部 AI への送信ログは残す。プロジェクトを消すと、`projects/<id>/` の中身と DB の関連レコードをすべて消す。アップロードを1件消すと、そのアップロードの元のファイルと `source/u<uploadID>/` を消す。過去のスキャンの検出結果と生出力は残す。アプリ自体はデータを暗号化しないので、OS のディスク暗号化を前提にしている（[初期セットアップガイド](setup-guide.md)）。

設定ファイルは OS のユーザー設定ディレクトリの `vulnora/config.json` で、データ保存先、ポート、docker のコマンドのパス、DB の接続先のファイル、②の `mode`・`publicURL`・`secretKeyFile` など、起動に必要なものだけを置く（`internal/config`）。

## 起動の方式

起動のしかたは2つある。①ローカルでは、どちらもブラウザからは `http://127.0.0.1:8765` で開く。②セルフホスト（設定の `mode` が `selfhost`）は、どちらの起動のしかたでも、リバースプロキシの後ろに置き、設定の `publicURL`（https）で開く（下の「セルフホスト」）。

### ホストで直接動かす

ビルドしたバイナリをそのまま実行する。スキャン用のコンテナには、データ保存先のディレクトリをバインドマウントで渡す。必要なのは Docker だけ（ビルドには Go と Node.js も要る）。

### Docker Compose で動かす

`infra/compose.yaml` でアプリ自身もコンテナに入れる。Go と Node.js は要らない。

```mermaid
flowchart LR
    B["ブラウザ"] -->|"127.0.0.1:8765 だけ公開"| V
    subgraph COMPOSE["Docker Compose"]
        V["vulnora<br/>distroless、非root、読み取り専用"]
        P["docker-proxy<br/>許可した API だけ通す"]
        V -->|"内部ネットワーク dockerapi"| P
    end
    P -->|"docker.sock（読み取り専用でマウント）"| E["ホストの Docker Engine"]
    E --> S["スキャン用コンテナ"]
    VOL[("名前付きボリューム<br/>vulnora-data")]
    V --- VOL
    S -.->|"ボリュームの一部を<br/>volume-subpath でマウント"| VOL
```

ホストで直接動かすときとの違いは3点。

- アプリのコンテナには Docker ソケットを渡さず、docker-socket-proxy を挟む。コンテナの作成、起動、状態確認、ログ、削除と、イメージの取得だけを通し、exec、build、volume、network などは拒否する
- データは名前付きボリューム `vulnora-data` に置き、スキャン用コンテナにはその一部を `volume-subpath` でマウントする。アプリのコンテナ内のパスはホストの Docker から見えないため
- コンテナの中だけ `0.0.0.0` で待ち受ける。ホストで `0.0.0.0` を指定すると起動を拒否する

プロキシを挟んでも、コンテナを作れる権限がホストに対して強いことは変わらない。そのため、アプリが作るコンテナの設定（`--network none` など）はコードで固定し、利用者の入力で変えられないようにしてある。

### セルフホスト

設定で `mode` を `selfhost` にすると、②セルフホストとして動く（手順は [selfhost.md](selfhost.md)）。①との違いは次のとおり。スキャンと AI 解析は①と同じ。DB は①と同じく PostgreSQL。

| 項目 | ①ローカル | ②セルフホスト |
| --- | --- | --- |
| 待ち受け | `127.0.0.1`（コンテナ内だけ `0.0.0.0`） | 設定の `listenAddr`（IP アドレス） |
| 受け付ける Host と Origin | `127.0.0.1:{port}`、`localhost:{port}` | `publicURL` のホストだけ。`publicURL` が https でなければ起動しない（TLS はリバースプロキシで終端） |
| Cookie | `HttpOnly`、`SameSite=Strict` | それに加えて `Secure` |
| 秘密情報の鍵 | データ保存先の `secret-key`（無ければ作る） | 環境変数 `VULNORA_SECRET_KEY` か設定の `secretKeyFile`。無ければ起動しない。起動時に、DB の暗号化した値がすべて読めるかを確かめる |
| 外部 AI の API キー | OS の資格情報ストア | 上の鍵で暗号化して DB（`credentials`）に置く |
| ヘルスチェック | なし | `GET /healthz`（ログインなし、Host を確かめない、`ok` だけ返す） |
| CLI の接続先 | `http://127.0.0.1:{port}` | `publicURL` |
| 鍵の入れ替え | — | `vulnora rotate-secret-key`（サーバーを止めて実行。1つのトランザクションで暗号化し直す） |

## セキュリティの仕組み

「どんな攻撃を想定し、どこで防いでいるか」をまとめる。

| 想定する攻撃や事故 | 対策 | 実装の場所 |
| --- | --- | --- |
| 同じネットワークのほかの端末から操作される | ①は `127.0.0.1` だけで待ち受ける。Compose でも `127.0.0.1:8765:8765` でだけ公開する。②は、ほかの端末から使う前提なので、ログインと下の対策で守る。`publicURL` が https でない設定では起動しない | `cmd/vulnora`、`internal/config`、`infra/compose.yaml` |
| ブラウザで開いた悪意のあるサイトから API を叩かれる（CSRF） | 全 API でログインが要る。セッションは HttpOnly、SameSite=Strict の Cookie に入れる。状態を変えるリクエストは Origin を確かめる（ログインと最初のアカウントの作成も）。CORS は許可しない | `internal/server/middleware.go`、`internal/server/auth.go` |
| DNS リバインディング | Host ヘッダーが `127.0.0.1:{port}` か `localhost:{port}`（②は `publicURL` のホスト）でなければ拒否する。例外は②の `/healthz` だけで、`ok` 以外を返さない | 同上 |
| 同じ PC やネットワークのほかの人に、先にアカウントを作られる | 最初のアカウントは、起動時に表示する URL の1回限りのコード（10分で切れる）が無いと作れない。利用者が1人でもいれば、コードがあっても作れない。画面は、コードを読み取ったら URL から消す | `internal/auth`、`internal/server/auth.go` |
| パスワードを総当たりされる、DB が漏れてパスワードが分かる | パスワードは 12 文字以上で、Argon2id のハッシュだけを置く。失敗が5回続いたら待たせる（最長 15 分）。いない利用者でも同じ応答と時間にして、アカウントの有無を教えない | `internal/auth` |
| セッションや API トークンを盗まれる、DB から読まれる | DB には SHA-256 だけを置く。セッションは無操作7日・最長 30 日で切れ、ログアウトとパスワードの変更で失効する。API トークンは利用者ごとに発行し、期限を付けられ、画面で失効させられる。API トークンからは、パスワードの変更と新しいトークンの発行ができない | `internal/server/auth.go` |
| パスワードが漏れて、なりすまされる | 利用者が多要素認証（TOTP）を有効にしていれば、認証アプリのコードが無いとログインできない。コードは前後1つ分のずれまで受け付け、同じコードは2回使わせない。コードの失敗も、パスワードと同じ回数で待たせる。任意なので、有効にしていない利用者には効かない | `internal/auth/totp.go`、`internal/server/totp.go` |
| DB やバックアップが漏れて、多要素認証のキーや外部 AI の API キーが分かる | キーは、鍵（①はデータ保存先の `secret-key`、②はサーバーの設定で渡す鍵）で暗号化して DB に置く。②は外部 AI の API キーも同じ鍵で暗号化して置く。暗号化の context に用途と利用者の番号（参照キー）を入れ、別の行に写しても読めないようにする。復旧コードは SHA-256 だけを置く。鍵と DB の両方が漏れた場合は防げない（①はディスク暗号化が前提。②は鍵をデータ保存先とバックアップの外に置く）。鍵が漏れたら `rotate-secret-key` で入れ替える | `internal/auth/totp.go`、`internal/credential/sealed.go` |
| 開いたままの画面や盗まれたセッションから、多要素認証を勝手に登録・解除される | 登録と解除では、いまのパスワードも確かめる。API トークンからはできない。有効なキーは、解除しないと差し替えられない | `internal/server/totp.go` |
| 権限の弱い利用者（閲覧者、メンバー）が、できないはずの操作をする | 経路を登録するときに、必要なロールを必ず指定する（`router.handle`）。画面はボタンを出さないだけで、可否はサーバーが決める。ロールの変更、停止、パスワードの再設定で、その利用者のセッションを失効させる。API トークンからは利用者を管理できない | `internal/server/roles.go`、`internal/server/users.go` |
| 管理者が1人もいなくなり、誰も管理できなくなる | 最後の管理者（停止していない管理者が1人だけ）の停止、削除、ロールの変更を断る。管理者がパスワードを忘れたら、サーバーで `vulnora reset-password` を使う | `internal/store/users.go` |
| ID を書き換えて、ほかの組織のデータを読み書きされる | プロジェクト、スキャン、検出結果を指す経路は、ミドルウェアが利用者の組織と突き合わせ、合わなければ 404 を返す（①②は組織が1つ） | `internal/server/auth.go` |
| 取り込んだアーカイブで、保存先の外にファイルを書かれる（Zip Slip） | 絶対パス、`..`、ドライブ指定を含む名前を捨てる。シンボリックリンクやハードリンクは展開しない | `internal/upload/extract.go` |
| 巨大なファイルや zip 爆弾 | アップロードは2GBまで。展開後も合計2GB、20万ファイルまで。ヘッダーの申告ではなく、実際に書いた量で数える | `internal/upload` |
| 取り込んだコードがスキャン中に動いて外へ送る | コードは実行せず、対象の Dockerfile もビルドしない。ツールのコンテナは通信なし、読み取り専用、全 capability 削除、非 root | `internal/scan/docker.go` |
| 対象のリポジトリにツールの設定ファイルを置いてルールを弱められる | Gitleaks の設定を明示し、スキャン対象の直下にはアプリが作るディレクトリしか置かない | `internal/scan/tools.go` |
| シークレットがログや画面に出る | Gitleaks を `--redact` で動かし、生の値を DB、ログ、AI 入力に入れない | `internal/scan`、`internal/ai/mask.go` |
| コードに仕込まれた指示で AI が操られる | システム指示とデータを分けて渡す。出力の形を固定し、根拠を実在確認する。AI の出力で優先度やステータスを変えない | `internal/ai` |
| 構成図や検出結果に仕込まれた指示で、優先度の判定が操られる | 判定用のモデルは選択肢からしか答えられない。質問文はコードで固定し、データは別の項目で渡す。答えを選択肢と突き合わせて検証する。結果は提案にとどめ、優先度を自動では変えない | `internal/ai/judge.go`、`decision.go` |
| AI の接続先を外部に向けられる | 接続先をループバックに限り、接続の直前にも IP を確かめる。環境変数のプロキシとリダイレクトは使わない | `internal/ai/endpoint.go` |
| ローカル LLM に Ollama のクラウドモデルを選び、内容を ollama.com に送らせる | クラウドモデルを、名前と Ollama の API で見つけて拒否する。Ollama 側の `OLLAMA_NO_CLOUD=1` を `docs/usage.md` で案内する | `internal/ai/cloud.go` |
| 顧客のコードが、意図せず外部 AI に送られる。送る内容をすり替えられる。API キーが漏れる | 既定は無効で、管理者が有効にし、区分と送信レベルを決めたプロジェクトだけ。送る前に必ずプレビューを見せ、作った本人が画面のセッションで確認する（API トークンや別の利用者からは確認できない）。送るのは保存した内容だけで、SHA-256 を確かめる。送る直前にも設定を確かめ直す。送信先は `api.openai.com` と `api.anthropic.com` に固定し、リダイレクトに進まない。API キーは画面、ログ、監査ログに出さず、エラーの応答の本文も見せない | `internal/ai/external*.go`、`internal/server/ai_external.go` |
| 外部 AI の呼び出しで、意図しない費用がかかる | 1回あたりのトークン数と1日の回数の上限を、プレビュー、確認、送る直前に確かめる | `internal/ai/limits.go` |
| 画面に悪意のあるスクリプトを差し込まれる | CSP でインラインスクリプトと外部の読み込みを禁止する | `internal/server/middleware.go` |
| 構成図の画像（顧客の資料）で、展開すると巨大になる画像や付加情報が持ち込まれる。画像の中の文字で AI が操られる | 先頭のバイトで PNG と JPEG だけを受け付け、デコードの前に縦横（1万画素、合計4千万画素まで）を確かめる。読み直して PNG で書き出し、付加情報を消す。読み取りの指示はコードで固定したシステム指示に書き、画像の中の指示に従わないよう伝える。出力は JSON スキーマで縛って検証し、ラベルの記号を除き、ID はアプリが振り直して Mermaid を組み立てる。結果は「要確認」の下書きとして保存する | `internal/diagram/image.go`、`internal/ai/vision.go` |
| 構成図（リポジトリやアップロードから来る Mermaid）に仕込まれたスクリプトが画面で動く | 受け付けるのはテキストだけにし、種類と大きさを検証する。Mermaid は `securityLevel: "strict"` で動かし、できた SVG は DOM に差し込まず img で表示する。CSP は緩めない。作成する図のラベルは、記号を除いてから入れる | `internal/diagram`、`frontend/src/Diagram.tsx` |
| 登録した文書（顧客の資料）に仕込まれたスクリプトが画面で動く、シークレットが DB に残る | 受け付けるのはテキスト（.md、.txt）だけにし、拡張子と内容を検証する。本文は HTML に変換せず、テキストのまま表示する。シークレットらしい値は伏せてから保存する。ファイル名は表示にだけ使い、パスとしては使わない | `internal/document`、`internal/server/documents.go`、`frontend/src/Documents.tsx` |

## まだ無いもの

まだ作っていないもの。

- 外部 AI の Amazon Bedrock（保留）

バックアップの機能は、アプリには持たないと決めている。手順は [setup-guide.md](setup-guide.md) にある。
