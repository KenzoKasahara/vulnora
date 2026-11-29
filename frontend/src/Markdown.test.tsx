import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Markdown, parseMarkdown, safeHref } from "./Markdown";

function html(text: string): HTMLElement {
  const { container } = render(<Markdown text={text} />);
  return container.querySelector(".markdown") as HTMLElement;
}

describe("Markdown", () => {
  it("見出し、段落、箇条書き、コードブロックを要素にする", () => {
    const el = html('# 入力\n説明の1行目\n説明の2行目\n- 項目A\n  - 入れ子\n- 項目B\n1. 番号\n\n```json\n{"a": 1}\n```');
    expect(el.querySelector("h4")?.textContent).toBe("入力");
    expect(el.querySelector("p")?.querySelectorAll("br").length).toBe(1);
    expect(el.querySelectorAll("ul > li").length).toBe(3); // 項目A、入れ子、項目B
    expect(el.querySelector("ul ul li")?.textContent).toBe("入れ子");
    expect(el.querySelector("ol li")?.textContent).toBe("番号");
    expect(el.querySelector("pre code")?.textContent).toBe('{"a": 1}');
  });

  it("段落のすぐ後の箇条書きも箇条書きにする（既定のプロンプトの書き方）", () => {
    const blocks = parseMarkdown("入力:\n- 1つ目\n- 2つ目");
    expect(blocks.map((b) => b.kind)).toEqual(["paragraph", "list"]);
  });

  it("太字、斜体、インラインのコードを要素にし、コードの中は解釈しない", () => {
    const el = html("**強い** と *弱い* と `a **b**`");
    expect(el.querySelector("strong")?.textContent).toBe("強い");
    expect(el.querySelector("em")?.textContent).toBe("弱い");
    expect(el.querySelector("code")?.textContent).toBe("a **b**");
  });

  it("HTML のタグは要素にせず、文字として出す", () => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>alert(1)</script>';
    const el = html(`${evil}\n\n- ${evil}`);
    expect(el.querySelector("img")).toBeNull();
    expect(el.querySelector("script")).toBeNull();
    expect(el.textContent).toContain('<img src=x onerror="window.__pwned=1">');
  });

  it("http と https だけをリンクにし、新しいタブで開く", () => {
    const el = html("[公式](https://example.com/a) と [危険](javascript:alert(1)) と [相対](/api/me)");
    const links = el.querySelectorAll("a");
    expect(links.length).toBe(1);
    expect(links[0]?.getAttribute("href")).toBe("https://example.com/a");
    expect(links[0]?.getAttribute("rel")).toBe("noopener noreferrer");
    expect(el.textContent).toContain("[危険](javascript:alert(1))");
  });

  it("表を table にし、セルの中のインラインも解釈する（Issue #206）", () => {
    const el = html("前の段落\n| 項目 | 内容 |\n| --- | :---: |\n| `a` | **b** \\| c |\n| 欠け |\n\n後");
    expect(el.querySelectorAll("th").length).toBe(2);
    expect(el.querySelector("th")?.textContent).toBe("項目");
    const rows = el.querySelectorAll("tbody tr");
    expect(rows.length).toBe(2);
    expect(rows[0]?.querySelector("td code")?.textContent).toBe("a");
    expect(rows[0]?.querySelectorAll("td")[1]?.textContent).toBe("b | c");
    expect(rows[1]?.querySelectorAll("td").length).toBe(2); // 欠けた列は空のセルにする
    expect(el.querySelectorAll("p").length).toBe(2);
  });

  it("区切りの行が無ければ、| で始まる行も段落にする", () => {
    expect(parseMarkdown("| a | b |\n| c | d |").map((b) => b.kind)).toEqual(["paragraph"]);
  });

  it("表のセルの HTML も文字として出す", () => {
    const el = html("| a |\n| --- |\n| <img src=x onerror=alert(1)> |");
    expect(el.querySelector("img")).toBeNull();
    expect(el.querySelector("td")?.textContent).toBe("<img src=x onerror=alert(1)>");
  });

  it.each([
    ["https://example.com", "https://example.com"],
    ["HTTP://example.com", "HTTP://example.com"],
    ["javascript:alert(1)", null],
    ["data:text/html,x", null],
    ["//example.com", null],
  ])("safeHref(%s)", (url, want) => {
    expect(safeHref(url)).toBe(want);
  });
});
