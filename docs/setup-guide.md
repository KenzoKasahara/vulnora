# 初期セットアップガイド

vulnora は顧客から預かった非公開のコードや、スキャンで見つかったシークレットの場所を PC に保存する。アプリ自体はデータを暗号化しないので、PC 側で守る必要がある。顧客の非公開コードを取り込む前に、この文書の3つの作業を済ませる（公開のサンプルで試すだけなら、後でもよい）。

1. ディスク暗号化を有効にする（必須）
2. データ保存先を本人だけが読み書きできるようにする
3. バックアップを取るなら、暗号化して保管する

アプリの起動の手順は [README](../README.md#はじめかた) と、[入れ方と起動の詳しい手順](install.md) にある。

## 1. ディスク暗号化を有効にする

vulnora の利用には、OS のディスク暗号化が前提になる。PC の紛失や盗難、ディスクの廃棄のときに、DB やアップロードしたコードをそのまま読まれないようにするため。データ保存先があるドライブを暗号化する。

| OS | 使う機能 | 確かめ方 |
| --- | --- | --- |
| Windows | BitLocker（Home エディションは「デバイスの暗号化」） | 設定 > プライバシーとセキュリティ > デバイスの暗号化（Pro 以上は「BitLocker ドライブ暗号化」）。管理者のターミナルなら `manage-bde -status C:` で「保護状態: 保護はオンです」と出る |
| macOS | FileVault | `fdesetup status` で `FileVault is On.` と出る |
| Linux | LUKS | `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS` で、`/` や `/home` の上に `crypt` の行がある |

Linux の LUKS は OS のインストール時に設定するのが普通で、あとから有効にするには再インストールか `cryptsetup reencrypt` が必要になる。手間はかかるが、暗号化していない PC に顧客のコードを入れない。

確かめるドライブは、起動方法によって違う。

| 起動方法 | データがある場所 | 暗号化するドライブ |
| --- | --- | --- |
| バイナリをホストで直接動かす | 既定は `~/.vulnora/`。設定ファイルの `dataDir` で変えられる。DB は PostgreSQL のデータの場所（[入れ方と起動の詳しい手順](install.md#ソースからビルドする)の例では、Docker の名前付きボリューム `vulnora-pgdata-host`） | `dataDir` があるドライブと、PostgreSQL のデータがあるドライブ（Docker なら Docker の仮想ディスクがあるドライブ） |
| Docker Compose | 名前付きボリューム `vulnora-data`（ワークスペース）と `vulnora-pgdata`（DB）。Docker Desktop では Docker の仮想ディスクの中にある | Docker の仮想ディスクがあるドライブ（Windows は既定で `%LOCALAPPDATA%\Docker\wsl` の C ドライブ、macOS は `~/Library/Containers/com.docker.docker/Data/vms`） |

Docker Desktop の設定（Resources > Advanced > Disk image location）で仮想ディスクを別のドライブに移しているなら、移した先のドライブも暗号化する。外付けドライブに `dataDir` を置く場合も同じで、BitLocker To Go や FileVault（APFS の暗号化）、LUKS で暗号化しておく。

## 2. データ保存先を本人だけが読み書きできるようにする

アプリは起動時にデータ保存先を作り、権限を本人だけ（ディレクトリは `700`、ファイルは `600`）に絞る。ただし Windows ではこの指定がほとんど効かず、ユーザーフォルダーの既定のアクセス権に頼っている。初回の起動後に一度だけ確かめておく。

macOS と Linux では、`drwx------` と出れば問題ない。

```sh
ls -ld ~/.vulnora
```

ほかの表示なら `chmod 700 ~/.vulnora` で直す。

Windows では、アクセスできるのが本人、`SYSTEM`、`Administrators` だけであることを確かめる。`Users` や `Everyone` が出たら、ほかのユーザーも読めてしまう。

```sh
icacls "$USERPROFILE\.vulnora"
```

Docker Compose で動かす場合、データはアプリのコンテナのユーザー（UID 65532）が持つボリュームの中にあり、ホストのほかのユーザーからは見えない。ただし Docker を操作できる人はボリュームの中身も読める。Linux で `docker` グループに自分以外のユーザーを入れないこと。

もう一つ、`dataDir` を OneDrive、Dropbox、iCloud Drive などの同期フォルダーの中に置かない。同期した時点で顧客のコードが外部のサービスに送られてしまう（vulnora はクラウド同期の機能を持たず、データを PC の外に出さない前提で作っている）。既定の `~/.vulnora/` は同期の対象外だが、Windows で OneDrive の「PC フォルダーのバックアップ」を使っている場合は、`dataDir` をドキュメントやデスクトップの下に変えていないかも見ておく。

## 3. バックアップを取るなら、暗号化して保管する

いまのアプリにはバックアップの機能がない。必要なら、ここに書いた手順で利用者が手動で取る。アプリにはバックアップの機能を持たせず、データ保存先を利用者が手動で丸ごと固める方式にしている。DB は PostgreSQL なので、DB は `pg_dump` で取り、データ保存先と同じ時点のものを2つそろえて保管する。

バックアップには DB、アップロードしたコード、スキャン結果がそのまま入る。次の2点を必ず守る。

- 暗号化した場所に保管する。暗号化した外付けドライブに直接書き出すのがいちばん簡単。普通の USB メモリやクラウドストレージに平文のまま置かない
- アプリの外にあるバックアップは、アプリから消せない。画面でプロジェクトを削除しても、バックアップの中には顧客のコードが残る。契約が終わったら、そのプロジェクトを含むバックアップも自分で削除する

`secret-key`（多要素認証のキーを暗号化している鍵。Docker で動かすときは外部 AI の API キーも）は、DB と一緒に必ずバックアップに含める。DB だけを戻して `secret-key` が無いと、多要素認証を有効にしている利用者がログインできなくなる（そのときは、`vulnora reset-password -user メールアドレス -reset-totp` で解除する）。Docker で動かすときは、起動もできなくなる。手順は[入れ方の「鍵を戻せないとき」](install.md#鍵を戻せないとき)にある。

バックアップから外すものは次の4つ。どれも起動や `update-db` で作り直されるので、戻すときに困らない。

| 外すもの | 理由 |
| --- | --- |
| `trivy-cache/` | Trivy の脆弱性 DB で、サイズが大きい。`update-db` で取り直せる |
| `intel/` | EPSS と KEV の公開データ。`update-db` で取り直せる |
| `cli-token` | CLI 用に保存した API トークン（`vulnora set-token`）。バックアップに秘密情報を入れないため。戻したあとに、画面で発行し直す |
| `setup-code` | 最初のアカウント用の1回限りのコード。使い捨てで、戻す意味がない |

下のコマンドは、このほかに `token` と `login-code` も外す。ログインの導入より前の版が使っていたファイルで、`token` は共有トークン（秘密情報）。いまの版は起動時に消すが、古い版から上げて一度も起動していないと残っている。

### バイナリをホストで直接動かしている場合

アプリを止めてから取る。動いたまま取ると、DB とデータ保存先の中身がずれることがある。DB のコマンドは、[入れ方と起動の詳しい手順](install.md#ソースからビルドする)の例（PostgreSQL を `vulnora-postgres` というコンテナで動かす）のときのもの。自分で用意した PostgreSQL なら、その接続先に `pg_dump` と `pg_restore` を使う。

```sh
# アプリを止めてから実行する。出力先は暗号化したドライブにする
docker exec vulnora-postgres pg_dump -U vulnora -Fc vulnora > vulnora-db.dump
tar -czf vulnora-backup.tar.gz -C ~/.vulnora --exclude ./trivy-cache --exclude ./intel --exclude ./cli-token --exclude ./setup-code --exclude ./token --exclude ./login-code .
```

戻すときは、いまのデータ保存先を退避してから展開する。

```sh
# アプリを止めてから実行する
mv ~/.vulnora ~/.vulnora.old
mkdir ~/.vulnora && chmod 700 ~/.vulnora
tar -xzf vulnora-backup.tar.gz -C ~/.vulnora
docker exec -i vulnora-postgres pg_restore -U vulnora -d vulnora --clean --if-exists < vulnora-db.dump

# Trivy の脆弱性 DB と、EPSS・KEV のデータを取り直してから起動する
./vulnora update-db
./vulnora
```

起動したら画面でプロジェクトと検出結果が戻っていることを確かめ、`~/.vulnora.old` を削除する。アカウントは DB に入っているので、バックアップを取ったときのメールアドレスとパスワードでログインする。

### Docker Compose で動かしている場合

DB は同梱の PostgreSQL から `pg_dump` で取り出す。データ保存先は、ボリュームの中身を、アプリの Dockerfile でも使っている `docker` の CLI イメージ（digest で固定済み）で固める。どちらも標準出力経由でホストに書き出す。ホストのフォルダーをマウントしないので、Git Bash でもパスの書き換えが起きない。

```sh
# アプリだけを止める（DB は動かしたまま。ボリュームは残る）
docker compose -f infra/compose.yaml stop vulnora

# バックアップを取る。出力先は暗号化したドライブにする
docker compose -f infra/compose.yaml exec -T postgres pg_dump -U vulnora -Fc vulnora > vulnora-db.dump
docker run --rm --network none -v vulnora-data:/data:ro \
  docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 \
  sh -c 'tar -czf - -C /data --exclude ./trivy-cache --exclude ./intel --exclude ./cli-token --exclude ./setup-code --exclude ./token --exclude ./login-code .' > vulnora-backup.tar.gz

# アプリを起動し直す
docker compose -f infra/compose.yaml start vulnora
```

戻すときは、DB を `pg_restore` で入れ直し、ボリュームの中身を消してから展開し、所有者をアプリのユーザー（65532）に合わせる。ボリューム自体は消さずに使い回す。

```sh
docker compose -f infra/compose.yaml stop vulnora

docker compose -f infra/compose.yaml exec -T postgres pg_restore -U vulnora -d vulnora --clean --if-exists < vulnora-db.dump

docker run --rm -i --network none -v vulnora-data:/data \
  docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 \
  sh -c 'find /data -mindepth 1 -delete && tar -xzf - -C /data && chown -R 65532:65532 /data && chmod 700 /data' < vulnora-backup.tar.gz

# Trivy の脆弱性 DB と、EPSS・KEV のデータを取り直してから起動する。アカウントは DB に入っているので、バックアップを取ったときのメールアドレスとパスワードでログインする
docker compose -f infra/compose.yaml run --rm vulnora update-db
docker compose -f infra/compose.yaml start vulnora
```

`find /data -mindepth 1 -delete` はいまのデータをすべて消す。戻す前に、使うバックアップファイルが壊れていないか `tar -tzf vulnora-backup.tar.gz` で中身の一覧が出ることを確かめておく。

リストアの手順は、データが消えてから初めて試すと失敗に気づけない。最初のバックアップを取ったら、一度は戻すところまで試しておく。

## 確認リスト

- [ ] データ保存先があるドライブ（Docker なら Docker の仮想ディスクがあるドライブ）が暗号化されている
- [ ] データ保存先にアクセスできるのが本人だけになっている
- [ ] データ保存先がクラウドの同期フォルダーの中にない
- [ ] バックアップを取るなら、暗号化した場所に保管し、一度は戻すところまで試した
- [ ] 契約が終わったプロジェクトは、アプリでの削除に加えて、バックアップからも削除する
