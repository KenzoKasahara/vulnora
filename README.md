# vulnora

リポジトリのセキュリティ監査アプリ。スキャンボタンで SAST、SCA、IaC、Secrets の脆弱性スキャンを行い、修正の優先度を画面で確認する。自分の PC で1人で使うこと（①ローカル）も、自分のサーバーに置いて複数人で使うこと（②セルフホスト）もできる。

ライセンスは [Apache License 2.0](LICENSE)。脆弱性の報告は [SECURITY.md](SECURITY.md)、開発への参加は [CONTRIBUTING.md](CONTRIBUTING.md) を見てください。

## はじめかた

要るのは [Docker](https://docs.docker.com/get-started/get-docker/) と Git だけ。Docker Desktop を起動しておく。AI は使わなくても動く（使うときの準備は「[AI の使い方](#ai-の使い方)」）。

```sh
git clone https://github.com/KenzoKasahara/vulnora.git
cd vulnora
./start.sh
```

Windows の PowerShell では、`./start.sh` の代わりに次を実行する（`-ExecutionPolicy Bypass` はこの1回の実行にだけ効き、PC の設定は変えない。clone したこのリポジトリの `start.ps1` にだけ使う）。

```powershell
powershell -ExecutionPolicy Bypass -File start.ps1
```

初回はビルドとスキャンツールの取得に数分かかる。終わると最初のアカウント（管理者）を作る URL（1回限り、10分で失効）が出るので、ブラウザで開いてメールアドレスとパスワード（12 文字以上）を決める。2回目からは同じコマンドで起動し、`http://127.0.0.1:8765/` を開いてログインする。

| したいこと | macOS・Linux | Windows（上のコマンドの末尾に付ける） |
| --- | --- | --- |
| 止める（データは残る） | `./start.sh --stop` | `-Stop` |
| スキャンツールとデータを取り直す（7 日を超えると画面に警告が出る） | `./start.sh --update` | `-Update` |

> [!IMPORTANT]
> 試すだけならこのまま使える。顧客の非公開コードを取り込む前に、[初期セットアップガイド](docs/setup-guide.md)でディスク暗号化を有効にし、データ保存先の権限を確かめる。アプリはデータを暗号化しないので、顧客のコードを扱うには PC 側で守ることが前提になる。

Docker Desktop は、従業員 250 人以上か年間売上 1,000 万ドル以上の組織では有償の契約が要る。代わりの Docker や、配布イメージ・リリースのバイナリ・ソースからのビルドで入れる方法は、[入れ方と起動の詳しい手順](docs/install.md)にある。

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
- 検出結果の解析と、構成図を踏まえた優先度を、AI が提案する（使うときだけ。下の「[AI の使い方](#ai-の使い方)」）

詳しくは [docs/usage.md](docs/usage.md) を見てください。

## AI の使い方

> [!NOTE]
> AI は使わなくてよい。スキャン、優先度の表示、対応状況の管理、レポートは、AI が無くてもすべて動く。AI の答えは「提案」として表示するだけで、優先度や対応状況は自動では変わらない。

AI を使う機能は次の3つ。使う機能の分だけ準備する。

| 機能 | 中身 | 使える AI |
| --- | --- | --- |
| 検出結果の解析 | 検出ごとに、要約、影響、修正方針、誤検出の可能性を示す | ローカル LLM、外部 AI（OpenAI、Anthropic） |
| 構成図を踏まえた優先度の提案 | 検出がどの部品にあり、外から届くかを構成図から見て、優先度を提案する | ローカル LLM だけ |
| 構成図の画像の読み取り | 構成図の画像から、図（Mermaid）の下書きを作る | ローカル LLM だけ |

### ローカル LLM

コードは PC（②セルフホストではサーバー）の外に出ない。

1. [Ollama](https://ollama.com/) を入れて起動する
2. 使う機能のモデルを取得する

   | 機能 | モデルの例 |
   | --- | --- |
   | 検出結果の解析 | `ollama pull gemma4:e4b` |
   | 構成図を踏まえた優先度の提案 | `ollama pull nimble` |
   | 構成図の画像の読み取り | `ollama pull qwen3.5:9b` |

3. 画面右上の「設定」で、接続先とモデルを保存する。接続先の既定は、Docker で動かすときは `http://host.docker.internal:11434/v1`、それ以外は `http://127.0.0.1:11434/v1`

Ollama のクラウドモデル（タグが `cloud` か `-cloud` で終わるもの）は使えない。Ollama が内容を外に送るため。詳しくは「[AI 解析（ローカル LLM）](docs/usage.md#ai-解析ローカル-llm)」。

### 外部 AI（OpenAI、Anthropic）

検出結果の解析にだけ使える。既定では無効で、次の3つがそろったときだけ、検出を1件ずつ、送る内容を画面で確かめてから送る。

1. 管理者が「設定」→「AI（外部への送信）」で送信を有効にし、プロバイダ、モデル、API キーを保存する
2. 管理者が、プロジェクトごとに送ってよい範囲（機密区分と送信レベル）を決める。既定は「送らない」
3. メンバー以上が、検出結果の詳細で「外部 AI に送る…」を押し、プレビューを確かめて送る

API キーは、OS の資格情報ストアに置く（Docker で動かすときと②セルフホストでは、暗号化して DB に置く）。費用を抑えるため、1回あたりのトークン数と1日の回数に上限がある（既定は 4,000 トークン、20 回。管理者が変えられる）。詳しくは「[外部 AI に送る](docs/usage.md#外部-ai-に送るopenaianthropic)」。

## ドキュメント

| 文書 | 中身 |
| --- | --- |
| [docs/usage.md](docs/usage.md) | 使い方（取り込み、スキャン、対応状況、AI 解析、レポート、CLI） |
| [docs/setup-guide.md](docs/setup-guide.md) | 顧客のコードを入れる前に済ませること（ディスク暗号化、データ保存先の権限、バックアップ） |
| [docs/install.md](docs/install.md) | 入れ方と起動の詳しい手順（配布イメージ、リリースのバイナリ、ソースからのビルド） |
| [docs/selfhost.md](docs/selfhost.md) | 自分のサーバーに置いて複数人で使う |
| [docs/architecture.md](docs/architecture.md) | アプリの構成（開発する人向け） |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 開発への参加（開発する人向け） |

## ディレクトリ

| 場所 | 中身 |
| --- | --- |
| `backend/` | Go。API サーバー、スキャン実行、画面の埋め込み |
| `frontend/` | React + Vite + TypeScript。Web UI |
| `infra/` | アプリの Dockerfile と Docker Compose |
| `docs/` | 上の文書 |

## 開発

テスト、リント、画面のビルドは、Docker だけで手元で流せる（Go と Node.js は要らない）。PR の前に通すチェック、DB を使うテスト、配布物の作り方、CI は [CONTRIBUTING.md](CONTRIBUTING.md) にある。

```sh
docker build -f infra/Dockerfile --target check --output type=cacheonly .
```
