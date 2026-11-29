#!/bin/sh
# 配布物を作る（Issue #94）。infra/Dockerfile の dist ステージから、--network=none で呼ぶ。
#
#   VERSION=v1.2.3 dist.sh /dist
#
# 6 つの組み合わせのバイナリをクロスコンパイルし、LICENSE、NOTICE、THIRD_PARTY_NOTICES.md と一緒にアーカイブにして、
# SHA256SUMS を作る。Linux と macOS は tar.gz、Windows は zip。署名は GitHub Actions（release.yml）で SHA256SUMS に行う。
set -eu

out=$1
: "${VERSION:?VERSION がありません}"
case "$VERSION" in
  *[!A-Za-z0-9._-]*) echo "VERSION に使えない文字があります: $VERSION" >&2; exit 1 ;;
esac

mkdir -p "$out"
work=$(mktemp -d)
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  goos=${target%/*}
  goarch=${target#*/}
  name="vulnora_${VERSION}_${goos}_${goarch}"
  dir="$work/$name"
  mkdir -p "$dir"
  exe=vulnora
  [ "$goos" = windows ] && exe=vulnora.exe
  CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
    -ldflags="-s -w -X main.version=$VERSION" -o "$dir/$exe" ./cmd/vulnora
  cp /src/LICENSE /src/NOTICE /src/THIRD_PARTY_NOTICES.md "$dir/"
  if [ "$goos" = windows ]; then
    (cd "$work" && zip -qr -X "$out/$name.zip" "$name")
  else
    tar -C "$work" -czf "$out/$name.tar.gz" "$name"
  fi
done
cp /src/THIRD_PARTY_NOTICES.md "$out/"
(cd "$out" && sha256sum vulnora_* THIRD_PARTY_NOTICES.md > SHA256SUMS)
rm -rf "$work"
cat "$out/SHA256SUMS"
