import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// バックエンドの待ち受け先。開発時は Vite のプロキシで同一オリジンにする（CLAUDE.md URLとオリジン）。
const backend = "http://127.0.0.1:8765";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      // Mermaid の ELK のレイアウト（elkjs。EPL-2.0 / GPL-3.0）を成果物に入れない（Issue #93。src/stubs/elk.ts）。
      // 入っていないことは、ビルドのあとに scripts/check-bundle.mjs で確かめる。
      // / で始まるパスは、Vite がプロジェクトのルート（frontend/）からのパスとして解決する。
      "elkjs/lib/elk.bundled.js": "/src/stubs/elk.ts",
    },
  },
  build: {
    // Go の embed で単一バイナリに埋め込む（backend/internal/web）。
    outDir: "../backend/internal/web/dist/app",
    emptyOutDir: true,
  },
  server: {
    host: "127.0.0.1",
    proxy: {
      // バックエンドは Host と Origin を検証するため、どちらもバックエンド自身の値に書き換える。
      "/api": { target: backend, changeOrigin: true, headers: { Origin: backend } },
      "/auth": { target: backend, changeOrigin: true },
    },
  },
});
