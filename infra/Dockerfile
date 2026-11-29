# vulnora のアプリ本体のイメージ。ビルドはリポジトリのルートを context にする（infra/compose.yaml）。
# テスト・リント・画面のビルド（画面のリントとテストを含む）だけを行うときは check ステージを指定する（README「開発」）:
#   docker build -f infra/Dockerfile --target check .
# 配布物（バイナリ、チェックサム、第三者のライセンスの一覧）を作るときは dist ステージを指定する（Issue #94）:
#   docker build -f infra/Dockerfile --target dist --build-arg VERSION=v1.2.3 --output type=local,dest=dist .
# マルチアーキのイメージは、画面とバイナリのビルドをビルドする機械の CPU（BUILDPLATFORM）で動かし、Go のクロスコンパイルで作る。
# 依存の取得だけが外部通信をし、ビルドとテストは --network=none で動かす。
# ベースイメージはタグと digest で固定する（要件定義書 v3「コンテナイメージ」）。更新は検証してから意図的に行う。確認日 2026-10-13（golang と docker は 2026-11-11、#26）。

# --- 画面のビルド ---
FROM --platform=$BUILDPLATFORM node:24.21.0-alpine@sha256:ebfe2f90462722a7a4de65e91990e97fe0d401c70e0e762c5b53302f905ec1c1 AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
RUN npm ci
COPY frontend/ ./
# 出力先は ../backend/internal/web/dist/app（vite.config.ts）。tsc の型チェックも含む。
RUN --network=none npm run build

# --- バイナリのビルド ---
FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS build
ARG TARGETOS TARGETARCH
# 版。リリースのビルドで --build-arg VERSION=v1.2.3 を渡す（vulnora version で表示する）。
ARG VERSION=dev
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
COPY --from=web /src/backend/internal/web/dist/app ./internal/web/dist/app
RUN --network=none CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/vulnora ./cmd/vulnora \
 && mkdir -p /out/data

# --- テストとリント（docker build --target check のときだけ実行する）---
FROM golangci/golangci-lint:v2.14.0-alpine@sha256:25925c95ebdc7aee39ecc0e6f4f33ac27b9a91718bc65fdf18a1a5c4c9325ee4 AS golangci

# --- 画面のリントとテスト（check ステージのときだけ動く。Issue #98）---
# Biome（リンターとフォーマッター）と Vitest。リリースやイメージのビルドでは動かさない。
FROM web AS webcheck
RUN --network=none npm run lint && npm test && touch /tmp/webcheck-ok

FROM build AS check
# 画面のリントとテストが通っていることを、このステージの前提にする。
COPY --from=webcheck /tmp/webcheck-ok /tmp/webcheck-ok
COPY --from=golangci /usr/bin/golangci-lint /usr/local/bin/golangci-lint
# CLI のローカルフォルダの取り込み（#175）のテストは、.gitignore に従うかを本物の git で確かめる。check ステージだけに入れ、実行用のイメージには入れない。
RUN apk add --no-cache git
RUN --network=none --mount=type=cache,target=/root/.cache \
    golangci-lint fmt --diff \
 && golangci-lint run \
 && go test ./...

# --- PostgreSQL でのテスト（infra/compose.test.yaml から起動する。Issue #89、#142）---
# DB を使うテストを、環境変数 VULNORA_TEST_POSTGRES_URL の PostgreSQL で流す。check ステージでは、DB を使うテストは飛ぶ。リントは check ステージで行う。
FROM build AS pgtest
RUN apk add --no-cache git
ENV GOFLAGS=-mod=readonly GOPROXY=off
CMD ["go", "test", "-count=1", "./..."]

# --- 第三者のライセンスの一覧（配布物とイメージに入れる。Issue #94）---
# Go の依存（配る組み合わせごと）と、画面の依存（成果物から外した elkjs と型の定義を除く）のライセンスの本文を集める。
FROM build AS notices
COPY --from=web /src/frontend/package-lock.json /src/frontend/package-lock.json
COPY --from=web /src/frontend/node_modules /src/frontend/node_modules
RUN --network=none go run ./cmd/notices -frontend ../frontend -o /src/THIRD_PARTY_NOTICES.md

# --- 配布物（docker build --target dist ... --output type=local,dest=dist）---
FROM notices AS distbuild
ARG VERSION=dev
RUN apk add --no-cache zip
COPY LICENSE NOTICE /src/
COPY infra/release/dist.sh /usr/local/bin/dist.sh
RUN --network=none VERSION=$VERSION sh /usr/local/bin/dist.sh /dist

FROM scratch AS dist
COPY --from=distbuild /dist/ /

# --- docker CLI（スキャン用コンテナの起動に使う。静的リンクのバイナリだけを取り出す）---
# 版を上げるときは、下の dockercli-src の DOCKER_CLI_VERSION と DOCKER_CLI_COMMIT も合わせる（合わないと dockernotices が止まる）。
FROM docker:29.9.2-cli@sha256:5e6baf67325a79f64ed3bed6863954d5e05d0f3d4e57cbdb14809346814bbfdb AS dockercli

# --- docker CLI のライセンス（Issue #130）---
# docker のイメージにはライセンスのファイルが無く、バイナリにも Go のモジュールの一覧が無い（GOPATH モードでビルドされている）。
# そこで、同じ版の docker/cli のソースを取り、コミットの SHA を確かめてから、ライセンスと NOTICE のファイルと vendor/modules.txt だけを残す。
# コミットは `git ls-remote https://github.com/docker/cli 'refs/tags/v<版>^{}'` で調べる。
FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS dockercli-src
ARG DOCKER_CLI_VERSION=29.9.2
ARG DOCKER_CLI_COMMIT=a82e528901260c8df6073311379eac65f92db204
RUN apk add --no-cache git \
 && git -c advice.detachedHead=false clone --quiet --depth 1 --branch "v${DOCKER_CLI_VERSION}" https://github.com/docker/cli /tmp/cli \
 && test "$(git -C /tmp/cli rev-parse HEAD)" = "${DOCKER_CLI_COMMIT}" \
 && mkdir -p /out \
 && cd /tmp/cli \
 && cp LICENSE NOTICE VERSION /out/ \
 && git rev-parse HEAD > /out/COMMIT \
 && find vendor -type f \( -iname 'licen*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'unlicense*' -o -name modules.txt \) | tar -cf - -T - | tar -xf - -C /out

# 同梱する docker CLI のライセンスの一覧を作る。バイナリに埋め込まれた版とコミットが、上のソースと合わなければ止まる。
FROM build AS dockernotices
COPY --from=dockercli-src /out /src/dockercli-src
COPY --from=dockercli /usr/local/bin/docker /src/dockercli-bin
RUN --network=none go run ./cmd/notices -dockercli /src/dockercli-src -dockercli-bin /src/dockercli-bin -o /src/THIRD_PARTY_NOTICES-docker-cli.md

# --- 実行用 ---
# シェルやパッケージマネージャーを持たない distroless を使い、非rootユーザー（65532）で動かす。
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
# PATH の通った場所に置き、`docker compose exec vulnora vulnora setup-url` のように / なしで呼べるようにする。
# Git Bash は / で始まる引数を Windows のパスに書き換えるため、/vulnora を渡すと失敗する。
COPY --from=build /out/vulnora /usr/local/bin/vulnora
# 名前付きボリュームは初回にこのディレクトリの所有者を引き継ぐ。スキャン用コンテナも同じユーザーで書き込む。
COPY --from=build --chown=65532:65532 /out/data /data
COPY infra/config.container.json /etc/vulnora/config.json
COPY LICENSE NOTICE /usr/share/doc/vulnora/
COPY --from=notices /src/THIRD_PARTY_NOTICES.md /usr/share/doc/vulnora/
COPY --from=dockernotices /src/THIRD_PARTY_NOTICES-docker-cli.md /usr/share/doc/vulnora/
ENV VULNORA_CONFIG=/etc/vulnora/config.json \
    HOME=/tmp
USER 65532:65532
EXPOSE 8765
# OCI のラベル（Issue #199）。ghcr.io は source でパッケージをリポジトリに紐づけ、licenses と description をパッケージのページに出す。
# マルチアーキのイメージでは、ghcr.io は description を index の annotation から読むので、release.yml でも付ける。
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/KenzoKasahara/vulnora" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="vulnora" \
      org.opencontainers.image.description="Security audit app for repositories (SAST, SCA, IaC, Secrets)" \
      org.opencontainers.image.version="${VERSION}"
ENTRYPOINT ["/usr/local/bin/vulnora"]
CMD ["serve"]
