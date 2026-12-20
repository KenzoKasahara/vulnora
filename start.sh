#!/bin/sh
# vulnora を Docker で起動する（macOS、Linux、WSL2）。
#
#   ./start.sh             起動する。初回はスキャンツールとデータを取得し、最初のアカウントを作る URL を表示する
#   ./start.sh --update    起動して、スキャンツールとデータを取得し直す（取得から 7 日を超えたとき）
#   ./start.sh --stop      止める（データは残る）
#
# Windows の PowerShell では start.ps1 を使う。
set -eu

cd "$(dirname "$0")"
COMPOSE="docker compose -f infra/compose.yaml"
URL="http://127.0.0.1:8765/"

update=0
case "${1:-}" in
  "") ;;
  --update) update=1 ;;
  --stop) $COMPOSE down; exit 0 ;;
  -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "知らないオプションです: $1（--help で使い方を表示）" >&2; exit 2 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "docker コマンドが見つかりません。Docker Desktop か Docker Engine を入れてから、もう一度実行してください。" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker が動いていません。Docker Desktop（または Docker Engine）を起動してから、もう一度実行してください。" >&2
  exit 1
fi

# データのボリュームがまだ無ければ初回とみなし、スキャンツールとデータを取得する。
if ! docker volume inspect vulnora-data >/dev/null 2>&1; then
  update=1
fi

echo "==> vulnora をビルドして起動します（初回は数分かかります）"
$COMPOSE up -d --build

if [ "$update" -eq 1 ]; then
  echo "==> スキャンツールのイメージ、脆弱性DB、EPSS と KEV のデータを取得します（初回は数分かかります）"
  if ! $COMPOSE run --rm vulnora update-db; then
    echo "取得に失敗しました。時間をおいて ./start.sh --update を実行してください（toomanyrequests と出たときは docker login してから）。" >&2
  fi
fi

echo
# アカウントがまだ無ければ、最初のアカウントを作る URL を発行する。あれば setup-url は「すでにアカウントがあります」で失敗する。
errfile=$(mktemp)
trap 'rm -f "$errfile"' EXIT
if $COMPOSE exec -T vulnora vulnora setup-url 2>"$errfile"; then
  echo "上の URL（1回限り、10分で失効）をブラウザで開き、最初のアカウント（管理者）を作ってください。"
  echo "失効したら、もう一度 ./start.sh を実行すると発行し直します。"
elif grep -q 'すでにアカウントがあります' "$errfile"; then
  echo "vulnora を起動しました。ブラウザで $URL を開いてログインしてください。"
else
  cat "$errfile" >&2
  echo "起動を確かめられませんでした。$COMPOSE logs vulnora でログを見てください。" >&2
  exit 1
fi
