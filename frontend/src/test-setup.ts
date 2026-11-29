import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// テストごとに、描いた画面を片付ける（Vitest の globals を使わないので、Testing Library の自動の片付けが効かない）。
afterEach(() => {
  cleanup();
});
