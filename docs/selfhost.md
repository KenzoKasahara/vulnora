# セルフホストで動かす

vulnora を自分のサーバーで動かし、複数人がブラウザからログインして使うための手順です（②セルフホスト）。1人で自分の PC で使う場合（①ローカル）は、この手順は要りません。README の「[はじめかた](../README.md#はじめかた)」を見てください。

## 全体の形

![セルフホストの全体の形: 利用者のブラウザと CLI は、https でリバースプロキシにつながる。リバースプロキシは TLS を終端し、Host を変えずに 127.0.0.1:8765 の vulnora に渡す。vulnora は PostgreSQL、データ保存先、Docker を使う。監視は GET /healthz を見る](images/selfhost-overview.svg)

| 項目 | 内容 |
| --- | --- |
| TLS | リバースプロキシ（Caddy、nginx など）で終端します。vulnora 自身は TLS を持ちません。`publicURL` が `https://` でないと起動しません |
| 受け付ける Host | `publicURL` のホストだけです。それ以外の Host のリクエストは 421 で拒否します（DNS リバインディング対策）。リバースプロキシは Host ヘッダーを書き換えずに渡してください |
| Origin | 状態を変えるリクエストは、Origin が `publicURL` と一致しなければ拒否します。CORS は許可しません |
| Cookie | セッションの Cookie に `Secure`、`HttpOnly`、`SameSite=Strict` を付けます |
| 秘密情報 | 外部 AI の API キーと TOTP のキーを、サーバーの設定で渡す鍵で暗号化（AES-256-GCM）して DB に置きます。OS の資格情報ストアは使いません |
| DB | PostgreSQL（Docker Compose では同梱のものを使います。8章）。前の版の SQLite のデータを移す仕組みはありません |
| ヘルスチェック | `GET /healthz`。ログインなしで呼べる唯一の API で、`{"status":"ok"}` だけを返します |

## 1. 鍵を作る

秘密情報を暗号化する鍵（32 バイト）を作ります。鍵はデータ保存先とは別の場所に置き、サーバーを動かす人だけが読めるようにしてください。

```sh
sudo install -d -m 700 -o vulnora /etc/vulnora
openssl rand -hex 32 | sudo tee /etc/vulnora/secret-key > /dev/null
sudo chown vulnora /etc/vulnora/secret-key && sudo chmod 600 /etc/vulnora/secret-key
```

鍵は、設定の `secretKeyFile` か、環境変数 `VULNORA_SECRET_KEY`（16進数の 64 文字。こちらが優先）で渡します。鍵が無いと起動しません。

鍵を失くすと、DB の外部 AI の API キーと TOTP のキーを読めなくなります。そうなったら、管理者が各利用者の多要素認証を解除して登録し直してもらい、外部 AI の API キーを入れ直します。DB のバックアップとは別に、鍵も安全な場所に控えてください。

## 2. 設定ファイルを書く

```json
{
  "mode": "selfhost",
  "publicURL": "https://vulnora.example.com",
  "listenAddr": "127.0.0.1",
  "port": 8765,
  "dataDir": "/var/lib/vulnora",
  "secretKeyFile": "/etc/vulnora/secret-key",
  "databaseURLFile": "/etc/vulnora/database-url"
}
```

| 項目 | 内容 |
| --- | --- |
| `mode` | `selfhost`。省略か `local` なら①ローカルとして動き、`publicURL` と `secretKeyFile` は使えません |
| `publicURL` | 利用者がブラウザで開く URL。`https://ホスト名[:ポート]` の形で、パスやクエリは付けられません |
| `listenAddr` | 待ち受けるアドレス（IP アドレス）。リバースプロキシが同じサーバーにあるなら `127.0.0.1` にしてください |
| `dataDir` | データ保存先。サーバーを動かすユーザーだけが読み書きできるようにします |
| `databaseURLFile` | DB（PostgreSQL）の接続先を書いたファイル。環境変数 `VULNORA_DATABASE_URL` でも渡せます（こちらが優先）。用意のしかたは8章 |
| `logFormat` | アプリのログの形式。`text`（省略時）か `json`（1行1つの JSON）。ログは標準エラー出力に出すので、docker や journald で集めて残してください。ログを集めて検索するなら `json` が便利です |

設定ファイルの場所は `-config` か環境変数 `VULNORA_CONFIG` で渡します。

## 3. リバースプロキシを置く

Caddy の例です。証明書は Caddy が取得します。

```caddyfile
vulnora.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

nginx の例です。Host をそのまま渡し、アップロードの上限（2GB）を vulnora に合わせます。

```nginx
server {
    listen 443 ssl;
    server_name vulnora.example.com;
    # ssl_certificate と ssl_certificate_key は環境に合わせて設定する

    client_max_body_size 2100m;
    proxy_request_buffering off;

    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header Host $host;
        proxy_read_timeout 600s;
    }
}
```

## 4. 起動する

```sh
vulnora update-db -config /etc/vulnora/config.json   # スキャンツールのイメージと脆弱性 DB を取得する（外部通信あり）
vulnora serve -config /etc/vulnora/config.json
```

データの更新は、サーバーで `vulnora update-db` を実行します（画面からは実行できません）。設定の画面の「スキャンのデータ」に、取得した日時と古さが出ます。定期的に更新するときは、OS のスケジューラーから `vulnora update-db` を呼びます（手順は[使い方の「定期的に更新する（OS のスケジューラー）」](usage.md#定期的に更新するos-のスケジューラー)。`-config` で、`serve` と同じ設定ファイルを渡します）。`update-db` はスキャンを待たないので、スキャンの実行中には実行しないでください（スキャンの途中で脆弱性 DB が入れ替わります）。

初回は、最初のアカウント（管理者）を作るための URL（`https://vulnora.example.com/setup?code=...`。10 分で失効、1回限り）が表示されます。ブラウザで開いてアカウントを作り、ほかの利用者は設定の画面から追加します。URL を出し直すときは、起動したまま `vulnora setup-url -config /etc/vulnora/config.json` を実行します（`serve` と同じ設定ファイルを渡す）。Docker Compose では `docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml exec vulnora vulnora setup-url` です。詳しい手順とうまくいかないときは、[使い方の「最初のアカウント（管理者）を作る」](usage.md#最初のアカウント管理者を作る)にあります。パスワードを忘れたときに使う `vulnora reset-password` にも、同じ `-config` を渡します（[使い方の「パスワードを忘れたとき」](usage.md#パスワードを忘れたとき)）。

起動時に、DB の暗号化した値がすべて渡された鍵で読めるかを確かめます。読めない値があれば起動しません（鍵の取り違えに気づくため）。

### Docker Compose で動かす

`infra/compose.yaml` は `127.0.0.1:8765` で公開するので、同じサーバーのリバースプロキシからつなげます。設定ファイルと鍵を渡す上書きのファイル（`infra/compose.selfhost.yaml`）と、設定ファイル（`infra/selfhost.config.json`）を作ります。どちらもリポジトリには入れません。

```yaml
# infra/compose.selfhost.yaml
services:
  vulnora:
    volumes:
      - ./selfhost.config.json:/etc/vulnora/config.json:ro
    secrets:
      - vulnora_secret_key
secrets:
  vulnora_secret_key:
    file: /etc/vulnora/secret-key
```

```json
{
  "mode": "selfhost",
  "publicURL": "https://vulnora.example.com",
  "listenAddr": "0.0.0.0",
  "port": 8765,
  "dataDir": "/data",
  "dockerPath": "/usr/local/bin/docker",
  "dataVolume": "vulnora-data",
  "secretKeyFile": "/run/secrets/vulnora_secret_key"
}
```

```sh
docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml up -d --build
docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml run --rm vulnora update-db
```

手元でビルドせずに、リリースの配布イメージ（ghcr.io）を使うこともできます。`VULNORA_IMAGE` に版と digest を付けたイメージを指定し、`cosign verify` で署名を確かめます。確かめられたときだけ `pull` して、`--build` の代わりに `--no-build` で起動します。`VULNORA_IMAGE` は、`docker compose` を実行するたびに要ります（[入れ方と起動の詳しい手順](install.md#配布イメージghcrioで起動する)）。

```sh
export VULNORA_IMAGE='ghcr.io/kenzokasahara/vulnora:v1.2.3@sha256:<リリースのページの digest>'
cosign verify "$VULNORA_IMAGE" \
  --certificate-identity-regexp '^https://github.com/KenzoKasahara/vulnora/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null \
  && docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml pull vulnora \
  && docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml up -d --no-build \
  && docker compose -f infra/compose.yaml -f infra/compose.selfhost.yaml run --rm vulnora update-db
```

鍵のファイルは、コンテナのユーザー（65532）が読める権限にしてください。DB は `infra/compose.yaml` に同梱した PostgreSQL を使うので、`databaseURLFile` は要りません（8章）。

### Docker で動かすときの危険と注意

vulnora はスキャンのたびにコンテナを作るので、Docker を操作する権限を持ちます。この権限はホストに対して強く、vulnora が乗っ取られたときの被害の大きさを決めます。次を理解したうえで動かしてください。

| 項目 | 内容 |
| --- | --- |
| Docker API の権限 | vulnora のコンテナには Docker ソケットをマウントせず、`docker-proxy`（tecnativa/docker-socket-proxy）を通して使います。プロキシは exec、build、volumes、networks などを拒否しますが、コンテナの作成と起動は許します。プロキシは作るコンテナの設定（特権、マウント、ネットワーク）を確かめないので、vulnora が乗っ取られると、ホストのファイルをマウントした特権コンテナを作られ、ホストを奪われるおそれがあります。イメージの取得も許すので、任意のレジストリからイメージを取得させられる（Docker が外部と通信する）おそれもあります。作るコンテナの設定をプロキシで制限できるかは検討しています |
| vulnora が作るコンテナ | 設定は `backend/internal/scan` に固定してあり、利用者の入力では変わりません。どのコンテナにも `--read-only`、`--cap-drop ALL`、`no-new-privileges`、非 root のユーザーを付けます。スキャン、PDF の変換、SBOM の変換のコンテナは、さらに `--network none`（外部通信なし）とメモリと PID の上限を付けます。マウントするのはデータ保存先（`vulnora-data`）の中だけで、スキャン対象は読み取り専用です。`update-db` のコンテナだけは、脆弱性 DB などを取得するために外部と通信し、メモリと PID の上限もありません。イメージは digest で固定し、`update-db` のときだけ取得します |
| 置き場所 | ほかの重要なサービスと同じホストに置かず、vulnora 専用のサーバーか VM で動かしてください。Docker を使うほかのアプリと同じホストに置くと、vulnora が乗っ取られたときに、それらも影響を受けます |
| 更新 | 脆弱性の修正は最新のリリースにだけ入ります（SECURITY.md）。リリースのページを確かめ、新しい版に上げてください |

`infra/compose.yaml` の次の設定は、安全のための前提になっています。変えないでください。

| 設定 | 変えるとどうなるか |
| --- | --- |
| `postgres` にポートを足す（`ports:`） | 同梱の PostgreSQL はパスワードを使わず（`trust`）、つながってきた相手を誰でも受け入れます。内部ネットワーク（`db`）に vulnora しかつながらないことが前提です。ポートを公開したり、ほかのサービスを `db` ネットワークにつないだりすると、DB を誰でも読み書きできるようになります。DB をほかのサービスと共有したいときは、同梱の PostgreSQL を使わず、パスワードを付けた PostgreSQL を用意してください（8章）。`infra/compose.yaml` は接続先を環境変数 `VULNORA_DATABASE_URL` で渡しており、環境変数は設定ファイルの `databaseURLFile` より優先されます。切り替えるときは、この環境変数を消し、パスワードを含む接続先は `databaseURLFile` のファイルで渡してください。環境変数に入れると、`docker inspect` で見えます |
| vulnora のポートの公開先（`127.0.0.1:8765:8765`） | `127.0.0.1:` を外すと、同じネットワークのほかの端末から、リバースプロキシ（TLS）を通らずに直接つながります。公開先は `127.0.0.1` のままにし、外からはリバースプロキシを通してください |
| `docker-proxy` の環境変数、`dockerapi` と `db` の `internal: true` | Docker API で許す操作が増えたり、プロキシと DB に外からつながるようになったりします |
| `read_only`、`cap_drop`、`no-new-privileges`、`user` | コンテナが乗っ取られたときの被害を小さくするための設定です |

## 5. 監視する

```sh
curl -fsS http://127.0.0.1:8765/healthz   # {"status":"ok"}。DB に届かなければ 503
```

`/healthz` は Host を確かめないので、Docker の healthcheck やロードバランサーから、公開の名前を使わずに呼べます。返すのは `status` だけで、版や内部の状態は返しません。

## 6. CLI を使う

②では、CLI は設定の `publicURL` に接続します。利用者の PC には、`mode` と `publicURL` だけを書いた設定ファイルを置き、画面で発行した API トークンを使います。

```json
{ "mode": "selfhost", "publicURL": "https://vulnora.example.com", "listenAddr": "127.0.0.1" }
```

```sh
export VULNORA_CONFIG=~/.config/vulnora/config.json
vulnora set-token          # 画面（設定 → API トークン）で発行したトークンを貼り付ける
vulnora projects
```

## 7. 鍵を入れ替える

鍵が漏れたときや、定期的に入れ替えるときは、サーバーを止めてから `rotate-secret-key` を実行します。DB の暗号化した値を、いまの鍵で読んで新しい鍵で暗号化し直します。1つでも読めない値があれば、何も変えません。

```sh
sudo systemctl stop vulnora
openssl rand -hex 32 > /etc/vulnora/secret-key.new && chmod 600 /etc/vulnora/secret-key.new
vulnora rotate-secret-key -config /etc/vulnora/config.json -new-key-file /etc/vulnora/secret-key.new
mv /etc/vulnora/secret-key.new /etc/vulnora/secret-key
sudo systemctl start vulnora
```

いまの鍵は、省略すると設定（`VULNORA_SECRET_KEY` か `secretKeyFile`）から読みます。別のファイルにあるときは `-old-key-file` で渡します。サーバーが動いている（待ち受けのポートが使われている）と、実行を断ります。

### ①ローカルから移すとき

①の DB とデータ保存先をそのまま②で使うときは、TOTP のキーが①の鍵（データ保存先の `secret-key`）で暗号化されています。②の鍵を作ってから、次で暗号化し直します。①の外部 AI の API キーは OS の資格情報ストアにあり、移りません。②の設定の画面で入れ直してください。

```sh
vulnora rotate-secret-key -config /etc/vulnora/config.json -old-key-file /var/lib/vulnora/secret-key -new-key-file /etc/vulnora/secret-key
```

## 8. DB（PostgreSQL）を用意する

DB は PostgreSQL です（PostgreSQL 18 で確かめています）。Docker Compose で動かすときは、`infra/compose.yaml` に同梱した PostgreSQL を使うので、この章の作業は要りません。同梱の PostgreSQL はホストに公開せず、vulnora との間の内部ネットワークにだけつなぎます。データは名前付きボリューム `vulnora-pgdata` に置きます。

バイナリで動かすときは、PostgreSQL を用意して、接続先を渡します。接続先はパスワードを含むので、設定ファイルには書かず、環境変数 `VULNORA_DATABASE_URL` か、`databaseURLFile` のファイル（サーバーを動かす人だけが読める権限）で渡します。

```sh
# 接続先の例（sslmode は DB の置き場所に合わせる。別のサーバーにあるなら verify-full を使う）
echo 'postgres://vulnora:パスワード@db.internal:5432/vulnora?sslmode=verify-full' | sudo tee /etc/vulnora/database-url > /dev/null
sudo chown vulnora /etc/vulnora/database-url && sudo chmod 600 /etc/vulnora/database-url
```

| 項目 | 内容 |
| --- | --- |
| DB の用意 | 空の DB と、その DB にテーブルを作れる利用者を用意します。テーブルは起動時に vulnora が作ります |
| 接続 | 1本だけ使います（書き込みを一列にするため） |
| データ保存先 | 取り込んだコード、スキャンの出力、構成図、文書の元ファイルはデータ保存先（`dataDir`）に置きます。DB とデータ保存先の両方が要ります |
| 前の版の SQLite | データ保存先に `vulnora.db` が残っていれば、起動時に知らせます。中身は PostgreSQL に移さず、ファイルも消しません。要らなければ自分で消してください。前の版のプロジェクトのフォルダー（`projects/<番号>/`）が残っていると、新しいプロジェクトと番号がぶつかるので起動しません。表示されたフォルダーを移すか消してから起動し直してください |
| 起動しないとき | 接続先が無い、`postgres://` で始まらない、つながらない、のどれかです。エラーに接続先（パスワード）は出しません |

## 9. バックアップ

サーバーを止めてから、DB を `pg_dump` で取り、データ保存先（ワークスペース）をコピーします。同じ時点のものをそろえて保管します。Docker Compose では、`docker compose -f infra/compose.yaml exec -T postgres pg_dump -U vulnora -Fc vulnora > vulnora.dump` で取れます（vulnora を止めても postgres は動いたままにします）。バックアップは暗号化してください（[初期セットアップガイド](setup-guide.md)）。鍵はバックアップと別の場所に保管します。同じ場所に置くと、バックアップが漏れたときに、暗号化した秘密情報も読まれます。
