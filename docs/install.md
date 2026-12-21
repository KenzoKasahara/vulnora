# 入れ方と起動の詳しい手順

まず試すだけなら、README の「[はじめかた](../README.md#はじめかた)」の起動スクリプトで足りる。この文書は、起動スクリプトの中身を自分で実行したいとき、配布イメージやリリースのバイナリを使うとき、ソースからビルドするときのためのもの。

| 方法 | 必要なもの | 向いているとき |
| --- | --- | --- |
| Docker で起動する（起動スクリプトと同じ） | Docker（Engine 26 以降） | まず試すとき。PostgreSQL も同梱している |
| リリースから入れる | Docker、PostgreSQL 18 | Go と Node.js を入れずに、ホストで直接動かすとき |
| ソースからビルドする | Go 1.27.5 以上、Node.js 24、Docker、PostgreSQL 18 | 開発するとき |

顧客の非公開コードを取り込む前に、[初期セットアップガイド](setup-guide.md)（ディスク暗号化、データ保存先の権限）を済ませる。複数人で使うときは、[セルフホストで動かす](selfhost.md)を見る。

## Docker について知っておくこと

スキャンは Docker のコンテナで動かすので、どの起動方法でも Docker が要る。

| 項目 | 内容 |
| --- | --- |
| Docker Desktop の契約 | 従業員 250 人以上、または年間売上 1,000 万ドル以上の組織では有償の契約が要る。個人、小規模の組織、教育、非商用の OSS は無償。条件は [Docker Subscription Service Agreement](https://www.docker.com/legal/docker-subscription-service-agreement/) で確かめる |
| 契約が要らない代わり | Linux や WSL2 の Docker Engine、Rancher Desktop、Colima など。`docker` コマンドが使えれば動く |
| Docker Hub の取得の制限 | `update-db` はスキャンツールのイメージを Docker Hub などから取る。ログインしない取得は IP アドレスごとに回数の制限がある（[Docker のページ](https://docs.docker.com/docker-hub/usage/)）。`toomanyrequests` が出たら、時間をおくか `docker login` してからやり直す |

## Docker で起動する

起動スクリプト（`start.sh`、`start.ps1`）は、この手順 1〜3 を順に実行する。初回の判定は、ボリューム `vulnora-data` があるかで行う。

```sh
# 1. ビルドして起動する
docker compose -f infra/compose.yaml up -d --build

# 2. スキャンツールのイメージ、Trivy の脆弱性DB、EPSS と KEV のデータを取得する
docker compose -f infra/compose.yaml run --rm vulnora update-db

# 3. 初回だけ: 最初のアカウント（管理者）を作るための URL（1回限り、10分で失効）を発行する
docker compose -f infra/compose.yaml exec vulnora vulnora setup-url
```

手順 3 の URL（`http://127.0.0.1:8765/setup?code=...`）をブラウザで開き、メールアドレスとパスワード（12 文字以上）で最初のアカウントを作る。2回目からは `http://127.0.0.1:8765/` を開いてログインする。うまくいかないときは[使い方の「最初のアカウント（管理者）を作る」](usage.md#最初のアカウント管理者を作る)を見る。

| 項目 | 内容 |
| --- | --- |
| 公開 | `127.0.0.1:8765` だけ。ホスト側のポートだけを変えると、Host の検証で接続を拒否する（`publicURL` を設定していないとき） |
| データ | 名前付きボリュームの `vulnora-data`（アップロード、スキャン結果）と `vulnora-pgdata`（同梱の PostgreSQL。ホストには公開しない） |
| Docker API | `docker-proxy`（tecnativa/docker-socket-proxy）経由で、コンテナの作成・起動・削除などとイメージ取得だけを通す。アプリのコンテナには Docker ソケットをマウントしない。それでもコンテナを作れる権限は、ホストに対して強い権限である |
| 設定を変えるとき | 公開先（`127.0.0.1:`）、PostgreSQL にポートを足さないこと、内部ネットワーク、コンテナの守りの設定は、安全のための前提。変えたときに起きることは[セルフホストの「Docker で動かすときの危険と注意」](selfhost.md#docker-で動かすときの危険と注意)にある |
| 全データ削除 | `docker compose -f infra/compose.yaml down` の後に `docker volume rm vulnora-data vulnora-pgdata` |
| 秘密情報の置き場所 | 外部 AI の API キーと多要素認証のキーは、`vulnora-data` の `secret-key` で暗号化して DB に置く（コンテナの中には OS の資格情報ストアが無いため。`infra/config.container.json` の `"credentialStore": "sealed"`） |

### secret-key をバックアップする

DB（`vulnora-pgdata`）を戻すときは、同じ時点の `secret-key` も要る。DB だけを戻して `secret-key` が無いと、保存した API キーと多要素認証のキーを読めない。[初期セットアップガイドの Docker の手順](setup-guide.md#docker-compose-で動かしている場合)で `vulnora-data` ごとバックアップしていれば、`secret-key` も入っている。DB だけをバックアップしているときは、`secret-key` も取り出す。

このあとのコマンドは、macOS と Linux のターミナルか、Windows の Git Bash か WSL で実行する。Windows PowerShell では、`>` で書き出したファイルの文字コードが変わって鍵として読めなくなり、`<` も使えない。コンテナの中のパスを `sh -c '...'` の中に書いているのは、Git Bash が `/` で始まる引数を Windows のパスに書き換えるのを避けるため。

```sh
# 本人だけが読める権限で書き出す
(umask 077; docker run --rm --network none -v vulnora-data:/data:ro \
  docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 \
  sh -c 'cat /data/secret-key' > secret-key)
```

`umask 077` で本人だけが読める権限になるのは macOS と Linux だけ。Windows では、ほかの人が読めないフォルダー（自分のユーザーのフォルダーなど）で実行する。`secret-key` は、DB のバックアップとは別の、暗号化した場所に移して保管する。移したら、作業したフォルダーに残ったファイルは消す。同じ場所に置くと、バックアップが漏れたときに、暗号化した秘密情報も読まれる。

起動したときに、DB の暗号化した値を `secret-key` で読めるかを確かめ、読めない値があれば起動を止める。そのときは、バックアップの `secret-key` を戻してから起動し直す。所有者はアプリのユーザー（65532）に合わせる。

```sh
docker compose -f infra/compose.yaml stop vulnora
docker run --rm -i --network none -v vulnora-data:/data \
  docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 \
  sh -c 'cat > /data/secret-key && chown 65532:65532 /data/secret-key && chmod 600 /data/secret-key' < secret-key
docker compose -f infra/compose.yaml start vulnora
```

### 鍵を戻せないとき

`secret-key` のバックアップが無いときは、読めなくなった値を消してから起動する。消したものは、あとで入れ直す。

1. アプリを止め、多要素認証を有効にしている利用者（登録の途中の利用者も含む）ごとに、多要素認証を解除する（仮のパスワードも表示される）

   ```sh
   docker compose -f infra/compose.yaml stop vulnora
   docker compose -f infra/compose.yaml run --rm vulnora reset-password -user <メールアドレス> -reset-totp
   ```

2. 保存した外部 AI の API キーを消す

   ```sh
   docker compose -f infra/compose.yaml exec -T postgres psql -U vulnora -d vulnora -c "DELETE FROM credentials WHERE ref LIKE 'ai-api-key:%'"
   ```

3. 起動する。管理者が設定の画面で API キーを入れ直し、利用者は仮のパスワードでログインして、パスワードと多要素認証を登録し直す

   ```sh
   docker compose -f infra/compose.yaml start vulnora
   ```

   `secret-key` が無くなっていれば、起動したときに新しく作られる。

### 配布イメージ（ghcr.io）で起動する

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

## リリースから入れる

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

## ソースからビルドする

```sh
# 0. DB（PostgreSQL）を用意する。Docker で動かす例。ホストの 127.0.0.1 にだけ公開し、パスワードを付ける
#    パスワードは控えておく（2回目からの起動でも VULNORA_DATABASE_URL に入れる）
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run -d --name vulnora-postgres --restart unless-stopped   -e POSTGRES_USER=vulnora -e POSTGRES_DB=vulnora -e POSTGRES_PASSWORD   -p 127.0.0.1:5432:5432 -v vulnora-pgdata-host:/var/lib/postgresql   postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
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

2回目からは `http://127.0.0.1:8765/` を開いてログインする。うまくいかないときは[使い方の「最初のアカウント（管理者）を作る」](usage.md#最初のアカウント管理者を作る)を見る。前の版（SQLite の頃）から上げるときは、[使い方の「以前の版から更新したとき」](usage.md#以前の版から更新したとき)を見る。

| 項目 | 内容 |
| --- | --- |
| 待ち受け | `127.0.0.1:8765`（ほかの端末からはつながらない） |
| DB の接続先 | 環境変数 `VULNORA_DATABASE_URL` か、設定の `databaseURLFile`（接続先を書いた、本人だけが読めるファイル）で渡す。パスワードを含むので、設定ファイルには直接書かない |
| データ保存先 | `~/.vulnora/`（アップロード、スキャン結果。本人だけが読み書きできる） |
| 設定ファイル | OS のユーザー設定ディレクトリの `vulnora/config.json`（`dataDir`、`port`、`dockerPath`、`databaseURLFile`）。`-config` で指定もできる |
| スキャンツール | Semgrep、Trivy、Checkov、Gitleaks を、`--network none`、読み取り専用、非 root のコンテナで動かす。版は `backend/internal/scan/images.json`（digest で固定） |

## データを定期的に更新する

`update-db` で取ったデータは、取得から 7 日を超えると画面に警告が出る。自動で更新するときは、OS のスケジューラー（cron、Windows のタスクスケジューラ）から呼ぶ（アプリにスケジュール実行の機能はない）。手順は[使い方の「定期的に更新する（OS のスケジューラー）」](usage.md#定期的に更新するos-のスケジューラー)にある。

## セルフホストで動かす

自分のサーバーに置くと、複数人がブラウザからログインして使える。設定で `mode` を `selfhost` にし、利用者が開く `https://` の URL（`publicURL`）と、秘密情報を暗号化する鍵を渡す。TLS はリバースプロキシで終端する。手順は [selfhost.md](selfhost.md) にある。

