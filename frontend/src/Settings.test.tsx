import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type Me } from "./api";
import { MeContext } from "./common";
import { Settings } from "./Settings";
import { me } from "./test-utils";

// 各項目が読み込むデータは、このテストでは要らない。外に通信しないよう、fetch は失敗させる。
beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function renderAs(role: Me["role"]) {
  return render(
    <MeContext.Provider value={me(role)}>
      <Settings onAccountChanged={() => {}} />
    </MeContext.Provider>,
  );
}

function nav() {
  return within(screen.getByRole("navigation", { name: "設定の項目" }));
}

// 見えている（hidden の中にない）見出しの文字。
function visibleHeadings(): string[] {
  return screen.queryAllByRole("heading", { level: 2 }).map((h) => h.textContent?.trim() ?? "");
}

describe("設定の画面（Issue #230）", () => {
  it("はじめは「アカウント」だけを出す", () => {
    renderAs("admin");
    const current = nav().getByRole("button", { name: "アカウント" });
    expect(current.getAttribute("aria-current")).toBe("page");
    const hs = visibleHeadings();
    expect(hs).toContain("パスワード");
    expect(hs).toContain("API トークン");
    expect(hs).not.toContain("利用者");
    expect(hs.some((h) => h.startsWith("スキャンのデータ"))).toBe(false);
  });

  it("左で選んだ項目だけを右に出し、選んでいる項目を示す", () => {
    renderAs("admin");
    fireEvent.click(nav().getByRole("button", { name: "利用者" }));
    expect(nav().getByRole("button", { name: "利用者" }).getAttribute("aria-current")).toBe("page");
    expect(nav().getByRole("button", { name: "アカウント" }).getAttribute("aria-current")).toBeNull();
    const hs = visibleHeadings();
    expect(hs).toEqual(["利用者"]);
  });

  it("切り替えても、出していない項目の入力は消えない（隠すだけ）", () => {
    const { container } = renderAs("admin");
    const account = container.querySelector("#settings-account") as HTMLElement;
    const input = account.querySelector("input") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "途中の入力" } });
    fireEvent.click(nav().getByRole("button", { name: "利用者" }));
    expect(account.hidden).toBe(true);
    fireEvent.click(nav().getByRole("button", { name: "アカウント" }));
    expect(account.hidden).toBe(false);
    expect((account.querySelector("input") as HTMLInputElement).value).toBe("途中の入力");
  });

  it("アカウントの中の見出しを選ぶと、アカウントを出す", () => {
    renderAs("admin");
    fireEvent.click(nav().getByRole("button", { name: "スキャンのデータ" }));
    fireEvent.click(nav().getByRole("button", { name: "API トークン" }));
    expect(nav().getByRole("button", { name: "アカウント" }).getAttribute("aria-current")).toBe("page");
    expect(visibleHeadings()).toContain("API トークン");
  });

  it("選んでいた管理者だけの項目が出せなくなったら、「アカウント」に戻す", () => {
    const { rerender } = renderAs("admin");
    fireEvent.click(nav().getByRole("button", { name: "利用者" }));
    rerender(
      <MeContext.Provider value={me("member")}>
        <Settings onAccountChanged={() => {}} />
      </MeContext.Provider>,
    );
    expect(nav().getByRole("button", { name: "アカウント" }).getAttribute("aria-current")).toBe("page");
    expect(visibleHeadings()).toContain("パスワード");
  });

  it("アカウントに、自分のログイン情報を出す（Issue #232）", () => {
    render(
      <MeContext.Provider value={{ ...me("member"), totpEnabled: true, recoveryCodesLeft: 7 }}>
        <Settings onAccountChanged={() => {}} />
      </MeContext.Provider>,
    );
    expect(visibleHeadings()[0]).toBe("ログイン情報");
    const info = document.querySelector(".account-info") as HTMLElement;
    const text = (info.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain("ログイン IDa@example.com");
    expect(text).toContain("組織テスト組織");
    expect(text).toContain("ロールメンバー");
    expect(text).toContain("多要素認証有効（復旧コードの残り 7 個）");
    expect(nav().getByRole("button", { name: "ログイン情報" })).toBeTruthy();
  });

  it.each([
    ["admin", true],
    ["member", false],
    ["viewer", false],
  ] as const)("%s に管理者だけの項目を出すか: %s", (role, isAdmin) => {
    const { container } = renderAs(role);
    for (const label of ["利用者", "優先度の加点", "AI（ローカル LLM）", "AI（外部への送信）", "プロンプト", "監査ログ"]) {
      expect(nav().queryByRole("button", { name: label }) !== null).toBe(isAdmin);
    }
    for (const id of ["settings-users", "settings-priority", "settings-ai", "settings-external-ai", "settings-prompt", "settings-audit"]) {
      expect(container.querySelector(`#${id}`) !== null).toBe(isAdmin);
    }
    expect(nav().getByRole("button", { name: "アカウント" })).toBeTruthy();
    expect(nav().getByRole("button", { name: "スキャンのデータ" })).toBeTruthy();
    expect(screen.queryByText(/管理者だけが変更できます/) !== null).toBe(!isAdmin);
  });
});

describe("優先度の加点（Issue #236）", () => {
  it("EPSS の閾値に何を入れればよいかの目安を出す", async () => {
    vi.spyOn(api, "getPrioritySettings").mockResolvedValue({
      epssThreshold: 0.1,
      defaultEpssThreshold: 0.1,
      intel: { epssDate: "2026-11-20", epssFetchedAt: null, kevVersion: "2026.11.20", kevFetchedAt: null },
    });
    renderAs("admin");
    fireEvent.click(nav().getByRole("button", { name: "優先度の加点" }));
    const guide = await screen.findByRole("note", { name: "閾値の目安" });
    const text = (guide.textContent ?? "").replace(/\s+/g, " ");
    // 既定の値と、その意味（確率が何 % 以上で上がるか）。
    expect(text).toContain("0.1（既定）");
    expect(text).toContain("10.0% 以上");
    // 下げたとき・上げたときに何が変わるか。
    expect(text).toContain("下げる");
    expect(text).toContain("上がる検出が増えます");
    expect(text).toContain("上げる");
    expect(text).toContain("上がる検出が減り");
    // KEV は閾値と関係がない。
    expect(text).toContain("閾値によらず P0");
  });
});
