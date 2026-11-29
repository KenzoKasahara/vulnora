// 画面の成果物に、入れないと決めたライブラリが入っていないかを確かめる（Issue #93）。npm run build のあとに動く。
// elkjs（EPL-2.0 / GPL-3.0）は vite.config.ts で差し替えている。差し替えが外れると、ELK の中の文字列が成果物に現れる。
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const out = new URL("../../backend/internal/web/dist/app/", import.meta.url);
const forbidden = [{ name: "elkjs", marker: "org.eclipse.elk" }];

function* files(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (/\.(js|mjs|css|html)$/.test(e.name)) yield p;
  }
}

let bad = 0;
for (const f of files(out.pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  const text = readFileSync(f, "utf8");
  for (const { name, marker } of forbidden) {
    if (text.includes(marker)) {
      console.error(`成果物に ${name} が入っています: ${f}`);
      bad++;
    }
  }
}
if (bad > 0) process.exit(1);
console.log("成果物の確認: 入れないと決めたライブラリは入っていません");
