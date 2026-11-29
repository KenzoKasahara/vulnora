import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api, type Me, type ProjectDocument } from "./api";
import { MeContext } from "./common";
import { me } from "./test-utils";
import { DocumentSection } from "./Documents";

const doc: ProjectDocument = {
  id: 7,
  projectId: 1,
  name: "spec.md",
  format: "md",
  masked: false,
  useForAI: false,
  sizeBytes: 120,
  sha256: "x",
  createdAt: "2026-11-13T00:00:00Z",
};

function renderAs(role: Me["role"]) {
  vi.spyOn(api, "listDocuments").mockResolvedValue({ items: [doc], total: 1, offset: 0, limit: 100 } as never);
  return render(
    <MeContext.Provider value={me(role)}>
      <DocumentSection projectId={1} />
    </MeContext.Provider>,
  );
}

describe("DocumentSection", () => {
  it.each([
    ["admin", true],
    ["member", true],
    ["viewer", false],
  ] as const)("%s には、登録と削除を出すか: %s", async (role, canEdit) => {
    renderAs(role);
    await screen.findByText("spec.md");
    expect(screen.queryByLabelText(/文書を登録/) !== null).toBe(canEdit);
    expect(screen.queryByRole("button", { name: "削除" }) !== null).toBe(canEdit);
    // 読むのは、どのロールでもできる。
    expect(screen.getByRole("button", { name: "読む" })).toBeTruthy();
  });

  it("説明に、登録する目的と、AI に渡る条件と、文書では変わらないことを書く（Issue #223）", async () => {
    renderAs("viewer");
    await screen.findByText("spec.md");
    const text = (document.body.textContent ?? "").replace(/\s+/g, " ");
    // 何のために登録するのか。
    expect(text).toContain("設計メモに書かれた前提");
    // 登録しただけでは渡らない。
    expect(text).toContain("AI に渡るのは「AI 解析に使う」を付けた文書だけ");
    // 何が起きないのか。
    expect(text).toContain("スキャンの対象にはなりません");
    expect(text).toContain("優先度・ステータス・例外は変わりません");
    // 渡した箇所の確かめ方。
    expect(text).toContain("「参考にした文書」で確かめられます");
    // 外部の AI へ渡る条件（送信レベルが「ファイル全体と文書」のとき）。
    expect(text).toContain("外部の AI への送信は既定で無効です");
    expect(text).toContain("「ファイル全体と文書」");
  });

  it("説明の細かい点は、箇条書きで出す（Issue #234）", async () => {
    renderAs("viewer");
    await screen.findByText("spec.md");
    const list = screen.getByRole("list", { name: "文書の扱い" });
    expect(list.querySelectorAll("li").length).toBe(4);
  });

  it("本文は HTML にせず、文字のまま出す（顧客の資料は信頼できない入力）", async () => {
    const body = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script># 見出し';
    vi.spyOn(api, "getDocument").mockResolvedValue({ ...doc, body });
    const { container } = renderAs("viewer");
    fireEvent.click(await screen.findByRole("button", { name: "読む" }));
    const pre = await screen.findByText((_, el) => el?.tagName === "PRE" && el.textContent === body);
    expect(pre.querySelector("img, script")).toBeNull();
    expect(container.querySelector("img, script")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});
