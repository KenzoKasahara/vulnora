# vulnora を Docker で起動する（Windows の PowerShell）。
#
#   powershell -ExecutionPolicy Bypass -File start.ps1            起動する。初回はスキャンツールとデータを取得し、最初のアカウントを作る URL を表示する
#   powershell -ExecutionPolicy Bypass -File start.ps1 -Update    起動して、スキャンツールとデータを取得し直す（取得から 7 日を超えたとき）
#   powershell -ExecutionPolicy Bypass -File start.ps1 -Stop      止める（データは残る）
#
# macOS、Linux、WSL2 では start.sh を使う。
param(
    [switch]$Update,
    [switch]$Stop
)
$ErrorActionPreference = 'Continue'
# docker の出力（UTF-8）を文字化けさせずに読むため。
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Set-Location -Path $PSScriptRoot
$compose = @('compose', '-f', 'infra/compose.yaml')
$url = 'http://127.0.0.1:8765/'

function Write-Fail([string]$message) {
    Write-Host $message -ForegroundColor Red
    exit 1
}

if ($Stop) {
    & docker @compose down
    exit $LASTEXITCODE
}

if ($null -eq (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Fail 'docker コマンドが見つかりません。Docker Desktop を入れてから、もう一度実行してください。'
}
& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Fail 'Docker が動いていません。Docker Desktop を起動してから、もう一度実行してください。'
}

# データのボリュームがまだ無ければ初回とみなし、スキャンツールとデータを取得する。
& docker volume inspect vulnora-data *> $null
if ($LASTEXITCODE -ne 0) {
    $Update = $true
}

Write-Host '==> vulnora をビルドして起動します（初回は数分かかります）'
& docker @compose up -d --build
if ($LASTEXITCODE -ne 0) {
    Write-Fail '起動に失敗しました。上のメッセージを確かめてください。'
}

if ($Update) {
    Write-Host '==> スキャンツールのイメージ、脆弱性DB、EPSS と KEV のデータを取得します（初回は数分かかります）'
    & docker @compose run --rm vulnora update-db
    if ($LASTEXITCODE -ne 0) {
        Write-Host '取得に失敗しました。時間をおいて -Update を付けて実行してください（toomanyrequests と出たときは docker login してから）。' -ForegroundColor Yellow
    }
}

Write-Host ''
# アカウントがまだ無ければ、最初のアカウントを作る URL を発行する。あれば setup-url は「すでにアカウントがあります」で失敗する。
$output = & docker @compose exec -T vulnora vulnora setup-url 2>&1
$code = $LASTEXITCODE
$text = ($output | ForEach-Object { "$_" }) -join "`n"
if ($code -eq 0) {
    Write-Host $text
    Write-Host '上の URL（1回限り、10分で失効）をブラウザで開き、最初のアカウント（管理者）を作ってください。'
    Write-Host '失効したら、もう一度 start.ps1 を実行すると発行し直します。'
} elseif ($text -match 'すでにアカウントがあります') {
    Write-Host "vulnora を起動しました。ブラウザで $url を開いてログインしてください。"
} else {
    Write-Host $text
    Write-Fail '起動を確かめられませんでした。docker compose -f infra/compose.yaml logs vulnora でログを見てください。'
}
