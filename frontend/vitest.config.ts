import { defineConfig, mergeConfig } from "vitest/config";
import viteConfig from "./vite.config.ts";

// 画面のテスト（Issue #98）。Vite の設定（React、elkjs の差し替え）をそのまま使い、jsdom の上で動かす。
// テストは外に通信しない。API はテストの中で fetch か api を差し替える。
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      environment: "jsdom",
      include: ["src/**/*.test.{ts,tsx}"],
      setupFiles: ["src/test-setup.ts"],
      restoreMocks: true,
      unstubGlobals: true,
    },
  }),
);
