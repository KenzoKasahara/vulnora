# vulnora

リポジトリのセキュリティ監査アプリ。スキャンボタンで SAST、SCA、IaC、Secrets の脆弱性スキャンを行い、修正の優先度を画面で確認する。自分の PC で1人で使うこと（①ローカル）も、自分のサーバーに置いて複数人で使うこと（②セルフホスト）もできる。

ライセンスは [Apache License 2.0](LICENSE)。脆弱性の報告は [SECURITY.md](SECURITY.md)、開発への参加は [CONTRIBUTING.md](CONTRIBUTING.md) を見てください。

## 見られる領域

> [!NOTE]
> 調べるのは、取り込んだリポジトリの中身（コード、依存ライブラリの定義、設定ファイル）だけである。動いているサーバー、OS、ネットワークにはつながず、対象のコードも実行しない。

- ○：見られる
- △：リポジトリにある定義ファイル（IaC、Dockerfile など）の範囲で見られる
- ×：見られない

| 領域 | 対応 | 主に見つけるもの | ツール |
| --- | :---: | --- | --- |
| アプリのコード（Web アプリ、API） | ○ | SQL の文字列連結、`eval`、シェルを通したコマンドの実行、`innerHTML`、TLS の検証の無効化、弱いハッシュ | Semgrep |
| 依存ライブラリ | ○ | 既知の脆弱性（CVE） | Trivy |
| シークレット | ○ | コードや設定に書かれた API キー、トークン、秘密鍵 | Gitleaks |
| クラウドの構成 | △ | Terraform、CloudFormation の暗号化の無効、公開の設定、広すぎる IAM の権限 | Checkov |
| コンテナ | △ | Dockerfile と Kubernetes の root での実行、特権コンテナ、`latest` タグ | Checkov |
| ミドルウェア | △ | IaC で作る DB やストレージの設定 | Checkov |
| ネットワーク | △ | セキュリティグループで SSH などを 0.0.0.0/0 に開けている | Checkov |
| OS のセキュリティ設定 | △ | コンテナの定義にある設定（実行ユーザー、capability） | Checkov |
| CI/CD | △ | GitHub Actions のワークフローの設定ミス | Checkov |
| 動いているシステム | × | 下の「見られないもの」 | なし |

### SAST の対象の言語

- Python
- JavaScript・TypeScript
- Go
- Java
- C・C++
- C#

### Checkov の対象

- Terraform
- CloudFormation
- Kubernetes
- Dockerfile
- GitHub Actions
- Serverless Framework

Helm と Kustomize は、外部のコマンドを動かすため対象外である。

### 見られないもの

- 動かしての検査（DAST、ペネトレーションテスト、ポートスキャン）
- サーバーに入っている OS とミドルウェアの版、パッチ、設定（`nginx.conf`、CIS ベンチマークなど）
- コンテナイメージの OS パッケージの脆弱性（対象の Dockerfile はビルドしない）
- 依存ライブラリのライセンス
- 認可の抜けなど、仕様に関わる不備

### 画面で見られること

- 検出を SAST、SCA、IaC、Secrets に分け、修正の優先度（P0〜P3）の順に並べる。依存ライブラリの脆弱性は、EPSS（悪用される見込み）と KEV（悪用が確認された脆弱性）で優先度を上げる
- システム構成図（Mermaid）を、Docker Compose、Kubernetes、Terraform か、構成図の画像から作る
- 構成図を踏まえた優先度を、ローカルの AI が提案する（提案だけで、優先度は自動では変えない）

詳しくは [docs/usage.md](docs/usage.md) を見てください。

## ドキュメント

使う人向け:

| 文書 | 場所 |
| --- | --- |
| 初期セットアップガイド（ディスク暗号化、データ保存先の権限、バックアップ） | [docs/setup-guide.md](docs/setup-guide.md) |
| 使い方（ログイン、取り込み、スキャン、対応状況、AI 解析、レポート、CLI） | [docs/usage.md](docs/usage.md) |
| セルフホストで動かす（公開の URL、リバースプロキシ、鍵の管理） | [docs/selfhost.md](docs/selfhost.md) |

開発する人向け:

| 文書 | 場所 |
| --- | --- |
| アプリの構成（使っている技術、処理の流れ、セキュリティの仕組み） | [docs/architecture.md](docs/architecture.md) |
| 開発への参加（PR の前のチェック、DB のテスト、配布物、CI） | [CONTRIBUTING.md](CONTRIBUTING.md) |

## ディレクトリ

| 場所 | 中身 |
| --- | --- |
| `backend/` | Go。API サーバー、スキャン実行、画面の埋め込み |
| `frontend/` | React + Vite + TypeScript。Web UI |
| `infra/` | アプリの Dockerfile と Docker Compose |
| `docs/` | 上の文書 |

## 入れ方と起動

起動の方法は3つある。手軽な順に、Docker で起動する、リリースのバイナリを入れる、ソースからビルドする。どの方法でも、先に[初期セットアップガイド](docs/setup-guide.md)（ディスク暗号化、データ保存先の権限）を済ませる。複数人で使うときは、[セルフホストで動かす](docs/selfhost.md)を見る。起動したあとの使い方は [docs/usage.md](docs/usage.md) にある。

| 方法 | 必要なもの | 向いているとき |
| --- | --- | --- |
| Docker で起動する | Docker（Engine 26 以降） | まず試すとき。PostgreSQL も同梱している |
| リリースから入れる | Docker、PostgreSQL 18 | Go と Node.js を入れずに、ホストで直接動かすとき |
| ソースからビルドする | Go 1.27.3 以上、Node.js 24、Docker、PostgreSQL 18 | 開発するとき |

### Docker について知っておくこと

スキャンは Docker のコンテナで動かすので、どの起動方法でも Docker が要る。

| 項目 | 内容 |
| --- | --- |
| Docker Desktop の契約 | 従業員 250 人以上、または年間売上 1,000 万ドル以上の組織では有償の契約が要る。個人、小規模の組織、教育、非商用の OSS は無償。条件は [Docker Subscription Service Agreement](https://www.docker.com/legal/docker-subscription-service-agreement/) で確かめる |
| 契約が要らない代わり | Linux や WSL2 の Docker Engine、Rancher Desktop、Colima など。`docker` コマンドが使えれば動く |
| Docker Hub の取得の制限 | `update-db` はスキャンツールのイメージを Docker Hub などから取る。ログインしない取得は IP アドレスごとに回数の制限がある（[Docker のページ](https://docs.docker.com/docker-hub/usage/)）。`toomanyrequests` が出たら、時間をおくか `docker login` してからやり直す |

### Docker で起動する

```sh
# 1. ビルドして起動する
docker compose -f infra/compose.yaml up -d --build

# 2. スキャンツールのイメージ、Trivy の脆弱性DB、EPSS と KEV のデータを取得する
docker compose -f infra/compose.yaml run --rm vulnora update-db

# 3. 初回だけ: 最初のアカウント（管理者）を作るための URL（1回限り、10分で失効）を発行する
docker compose -f infra/compose.yaml exec vulnora vulnora setup-url
```

手順 3 の URL（`http://127.0.0.1:8765/setup?code=...`）をブラウザで開き、メールアドレスとパスワード（12 文字以上）で最初のアカウントを作る。2回目からは `http://127.0.0.1:8765/` を開いてログインする。うまくいかないときは[使い方の「最初のアカウント（管理者）を作る」](docs/usage.md#最初のアカウント管理者を作る)を見る。

| 項目 | 内容 |
| --- | --- |
| 公開 | `127.0.0.1:8765` だけ。ホスト側のポートだけを変えると、Host の検証で接続を拒否する（`publicURL` を設定していないとき） |
| データ | 名前付きボリュームの `vulnora-data`（アップロード、スキャン結果）と `vulnora-pgdata`（同梱の PostgreSQL。ホストには公開しない） |
| Docker API | `docker-proxy`（tecnativa/docker-socket-proxy）経由で、コンテナの作成・起動・削除などとイメージ取得だけを通す。アプリのコンテナには Docker ソケットをマウントしない。それでもコンテナを作れる権限は、ホストに対して強い権限である |
| 設定を変えるとき | 公開先（`127.0.0.1:`）、PostgreSQL にポートを足さないこと、内部ネットワーク、コンテナの守りの設定は、安全のための前提。変えたときに起きることは[セルフホストの「Docker で動かすときの危険と注意」](docs/selfhost.md#docker-で動かすときの危険と注意)にある |
| 全データ削除 | `docker compose -f infra/compose.yaml down` の後に `docker volume rm vulnora-data vulnora-pgdata` |

#### 配布イメージ（ghcr.io）で起動する

手元でビルドせず、リリースのイメージで起動することもできる。`infra/compose.yaml` を使うので、リポジトリは取得しておく。イメージは `latest` ではなく、リリースのページに載っている版と digest で指定する。

```sh
# 1. 使うイメージを、版と digest で指定する（値はリリースのページから写す）
export VULNORA_IMAGE='ghcr.io/kenzokasahara/vulnora:v1.2.3@sha256:<リリースのページの digest>'

# 2. release.yml で作られたイメージかを cosign で確かめ、確かめられたときだけ取得して起動する
#    このあとの update-db と setup-url は、上の手順 2、3 と同じ
cosign verify "$VULNORA_IMAGE" \
  --certificate-identity-regexp '^https://github.com/KenzoKasahara/vulnora/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null \
  && docker compose -f infra/compose.yaml pull vulnora \
  && docker compose -f infra/compose.yaml up -d --no-build
```

- `cosign verify` が失敗したイメージは使わない。`@sha256:` の無い指定は、確かめたあとにタグが置き換わると確かめていないものを取るので使わない
- `VULNORA_IMAGE` は `docker compose` を実行するたびに要る。無いと `vulnora:local` を手元でビルドする。版を上げるときは、新しい版と digest にして手順 2 をやり直す

### リリースから入れる

[GitHub Releases](https://github.com/KenzoKasahara/vulnora/releases) に、Linux・macOS・Windows の amd64 と arm64 のバイナリがある。アプリは新しい版を確かめる通信をしないので、新しい版はリリースのページで確かめる。PostgreSQL の用意と起動は、下の「ソースからビルドする」の手順 0、3、4 と同じ。

```sh
# 1. 自分の OS と CPU のアーカイブと、SHA256SUMS、SHA256SUMS.sigstore.json をダウンロードする
# 2. チェックサムを確かめる
sha256sum -c SHA256SUMS --ignore-missing

# 3. SHA256SUMS が release.yml で作られたものかを確かめる（cosign が要る）
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/KenzoKasahara/vulnora/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS

# 4. 展開して、版を確かめる
tar -xzf vulnora_v1.2.3_linux_amd64.tar.gz && ./vulnora_v1.2.3_linux_amd64/vulnora version
```

アーカイブには `LICENSE`、`NOTICE`、第三者のソフトウェアのライセンスの一覧（`THIRD_PARTY_NOTICES.md`）が入っている。コンテナイメージでは `/usr/share/doc/vulnora/` にあり、同梱の docker CLI の一覧（`THIRD_PARTY_NOTICES-docker-cli.md`）もある。

### ソースからビルドする

```sh
# 0. DB（PostgreSQL）を用意する。Docker で動かす例。ホストの 127.0.0.1 にだけ公開し、パスワードを付ける
#    パスワードは控えておく（2回目からの起動でも VULNORA_DATABASE_URL に入れる）
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run -d --name vulnora-postgres --restart unless-stopped   -e POSTGRES_USER=vulnora -e POSTGRES_DB=vulnora -e POSTGRES_PASSWORD   -p 127.0.0.1:5432:5432 -v vulnora-pgdata-host:/var/lib/postgresql   postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b
export VULNORA_DATABASE_URL="postgres://vulnora:${POSTGRES_PASSWORD}@127.0.0.1:5432/vulnora?sslmode=disable"

# 1. 画面をビルドする（成果物は backend/internal/web/dist/app/ に出力され、バイナリに埋め込まれる）
cd frontend && npm ci && npm run build && cd ..

# 2. バイナリをビルドする
cd backend && go build -o vulnora ./cmd/vulnora

# 3. スキャンツールのイメージ、Trivy の脆弱性DB、EPSS と KEV のデータを取得する
#    （外部通信をするのは、この操作と、管理者が有効にした外部 AI への送信だけ）
./vulnora update-db

# 4. 起動する。初回は、表示された URL（1回限り、10分で失効）をブラウザで開いて、最初のアカウント（管理者）を作る
./vulnora

# URL が失効したら、起動したまま別のターミナルで発行し直す（前の URL は無効になる）
./vulnora setup-url
```

2回目からは `http://127.0.0.1:8765/` を開いてログインする。うまくいかないときは[使い方の「最初のアカウント（管理者）を作る」](docs/usage.md#最初のアカウント管理者を作る)を見る。前の版（SQLite の頃）から上げるときは、[使い方の「以前の版から更新したとき」](docs/usage.md#以前の版から更新したとき)を見る。

| 項目 | 内容 |
| --- | --- |
| 待ち受け | `127.0.0.1:8765`（ほかの端末からはつながらない） |
| DB の接続先 | 環境変数 `VULNORA_DATABASE_URL` か、設定の `databaseURLFile`（接続先を書いた、本人だけが読めるファイル）で渡す。パスワードを含むので、設定ファイルには直接書かない |
| データ保存先 | `~/.vulnora/`（アップロード、スキャン結果。本人だけが読み書きできる） |
| 設定ファイル | OS のユーザー設定ディレクトリの `vulnora/config.json`（`dataDir`、`port`、`dockerPath`、`databaseURLFile`）。`-config` で指定もできる |
| スキャンツール | Semgrep、Trivy、Checkov、Gitleaks を、`--network none`、読み取り専用、非 root のコンテナで動かす。版は `backend/internal/scan/images.json`（digest で固定） |

### データを定期的に更新する

`update-db` で取ったデータは、取得から 7 日を超えると画面に警告が出る。自動で更新するときは、OS のスケジューラー（cron、Windows のタスクスケジューラ）から呼ぶ（アプリにスケジュール実行の機能はない）。手順は[使い方の「定期的に更新する（OS のスケジューラー）」](docs/usage.md#定期的に更新するos-のスケジューラー)にある。

### セルフホストで動かす

自分のサーバーに置くと、複数人がブラウザからログインして使える。設定で `mode` を `selfhost` にし、利用者が開く `https://` の URL（`publicURL`）と、秘密情報を暗号化する鍵を渡す。TLS はリバースプロキシで終端する。手順は [docs/selfhost.md](docs/selfhost.md) にある。

## 開発

テスト、リント、画面のビルドは、Docker だけで手元で流せる（Go と Node.js は要らない）。PR の前に通すチェック、DB を使うテスト、配布物の作り方、CI は [CONTRIBUTING.md](CONTRIBUTING.md) にある。

```sh
docker build -f infra/Dockerfile --target check --output type=cacheonly .
```
