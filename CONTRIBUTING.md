# 開発に参加する

vulnora への Issue と PR を歓迎します。脆弱性の報告は Issue ではなく、[SECURITY.md](SECURITY.md) の方法で知らせてください。

## 始める前に

- 不具合の報告と機能の提案は、Issue に書いてください。機能を足す PR は、先に Issue で方針を相談してください。次の機能は作らないと決めています
  - 細かい権限の設定（利用者ごと、プロジェクトごとに操作を1つずつ許可する仕組み）
  - クラウド同期
  - チケット管理システムとの連携
  - 自動修正のプルリクエストの作成
  - 商用レベルの PDF レポート、HTML・JSON のレポート
  - 完全なペネトレーションテストの自動化
  - 全体のスキャンを定期的にやり直す仕組み（OS のスケジューラーから CLI を呼んでください）
  - スキャンの自動リトライ（失敗したツールは、手で再実行できます）
  - 監査ログへの署名
- アプリの構成は [docs/architecture.md](docs/architecture.md) にあります
- 文書とコードのコメントにある Issue の番号は、開発用のリポジトリのものです。このリポジトリの Issue とは対応しません

## 守ってほしいこと

vulnora は利用者の非公開のコードを扱うので、次の点を変える PR は、とくに慎重に見ます。

- 外部通信を足さない。スキャンの実行中は通信しない
- 取り込んだコードを実行しない。対象の Dockerfile をビルドしない
- シークレットの生値を、DB、ログ、レポート、AI の入力に入れない
- 認証、Host と Origin の確認、入力値の検証を弱めない
- SQL は必ずプレースホルダで組み立てる（DB は PostgreSQL。プレースホルダは `?` で書く）
- 依存を足すときは、公開から7日以上たった版をロックファイルで固定する

## 手順

1. Issue の番号でブランチを切ります（例: `fix/123-xxx`）
2. コミットのメッセージに Issue の番号を入れます（例: `#123 xxx を直す`）
3. PR の前に、手元で次の2つを通してください。PR を出すと、GitHub Actions の `ci.yml` が1つめと同じチェックと脆弱性検査を動かします。DB を使うテストは CI では動かないので、手元で流してください

   ```sh
   # リント、テスト、画面のビルド（DB を使うテストは飛ぶ。画面の Biome と Vitest も動く）
   docker build -f infra/Dockerfile --target check --output type=cacheonly .

   # DB を使うテストを PostgreSQL で流す
   docker compose -f infra/compose.test.yaml up --build --abort-on-container-exit --exit-code-from test
   docker compose -f infra/compose.test.yaml down
   ```

   画面（`frontend/`）だけを変えたときは、`npm run lint`、`npm test`、`npm run build` でも確かめられます。整形は `npm run format` です

4. PR の本文に、変えた内容、確かめた方法、`Closes #番号` を書いてください

テストデータに、本物の顧客のコードや有効なシークレットを入れないでください。シークレットは、テスト用にランダムに作った無効な値を使います。

## チェックの中身

| 項目 | 内容 |
| --- | --- |
| `check` で動くもの | 画面の `npm run lint`（Biome）、`npm test`（Vitest）、`npm run build`（tsc の型チェックを含む）、バイナリのビルド、`golangci-lint fmt --diff`、`golangci-lint run`、`go test ./...`（DB を使うテストは飛ぶ） |
| 外部通信 | 依存の取得（`npm ci`、`go mod download`）だけ。ビルド、リント、テストは `--network=none` で動く |
| 版 | アプリの Dockerfile と同じベースイメージを使う。golangci-lint もタグと digest で固定している（`infra/Dockerfile`） |
| 結果 | 失敗すると終了コードが 0 以外になる。ソースが変わっていなければ前回の成功（キャッシュ）を使う。必ず流し直すときは `--no-cache-filter check`、ログを全部見るときは `--progress=plain` を付ける |
| DB を使うテスト | テスト専用の PostgreSQL（18.7。digest で固定）で流す。データは tmpfs に置き、ポートを公開せず、外に出られないネットワークで動く。テストごとに schema を分ける |
| 画面の開発 | `backend` を起動したうえで、`frontend/` で `npm run dev`。Vite のプロキシで同一オリジンにする |

## 配布物を手元で作る

リリース（`.github/workflows/release.yml`）と同じ配布物を、タグを打つ前に手元で作れます。

```sh
docker build -f infra/Dockerfile --target dist --build-arg VERSION=v0.0.0-test --output type=local,dest=dist .
```

`dist/` に、6 つの組み合わせのアーカイブ、`SHA256SUMS`、`THIRD_PARTY_NOTICES.md` ができます。署名と GitHub Releases への登録は、タグを push したときに release.yml だけが行います（下書きで作り、中身を確かめてから手で公開する）。release.yml を手動で動かすと、署名も公開もしない試しになります。

## CI（GitHub Actions）

| ワークフロー | 動くとき | 内容 |
| --- | --- | --- |
| `ci.yml` | PR と main への push | `check` と、`vuln.yml` と同じ脆弱性検査 |
| `vuln.yml` | 週1回（月曜 9:00、日本時間）と手動。メンテナーの開発用のリポジトリでだけ動く | Trivy で、依存ライブラリ（`go.sum`、`package-lock.json`）とアプリのイメージを検査する。修正版のある HIGH と CRITICAL があれば失敗し、メンテナーにメールが届く |
| `release.yml` | タグの push（手動では、署名も公開もしない試し） | 上の「配布物を手元で作る」と同じ配布物に署名を付けて、GitHub Releases に下書きで登録する |

`ci.yml` はこのリポジトリでだけ動きます（フォークからの PR も、このリポジトリの側で動きます）。`release.yml` の署名と公開は、このリポジトリで、かつリポジトリ変数 `VULNORA_PUBLIC_REPO` が `true` のときだけ動きます。フォークでタグを打っても、署名も公開もしません。`vuln.yml` は、この変数が `true` のリポジトリでは動きません。

アクションはコミット SHA で固定し、権限は `contents: read` だけにします。例外は `release.yml` の公開のジョブだけで、公開するときにだけ動き、署名とリリースの作成に要る書き込みの権限を持ちます。配布物を作るジョブは読み取りの権限だけで動き、公開のジョブは、受け取った配布物のチェックサムを確かめてから署名します。Trivy はアプリの SCA と同じ digest（`backend/internal/scan/images.json`）を使います。

## ライセンス

送っていただいた変更は、このリポジトリと同じ Apache License 2.0 で提供されるものとします（LICENSE の第5条）。
