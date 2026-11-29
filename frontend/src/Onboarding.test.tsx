import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type Project } from "./api";
import { MeContext } from "./common";
import { Onboarding } from "./Onboarding";
import { FLAG_EXPORTED, FLAG_ONBOARDING_DISMISSED, FLAG_VIEWED_FINDINGS, readFlag, writeFlag } from "./prefs";
import { me } from "./test-utils";

const project = (id: number) => ({ id, name: `p${id}`, createdAt: `2026-11-0${id}T00:00:00Z` }) as Project;
const list = <T,>(items: T[]) => ({ items, total: items.length, offset: 0, limit: 100 }) as never;

function setup(role: "viewer" | "member", opts: { uploads?: number; scan?: "succeeded" | "failed" | null } = {}) {
  vi.spyOn(api, "listUploads").mockResolvedValue(list(Array.from({ length: opts.uploads ?? 0 }, (_, i) => ({ id: i + 1 }))));
  vi.spyOn(api, "listScans").mockResolvedValue(list(opts.scan ? [{ id: 7, status: opts.scan }] : []));
  const onSettled = vi.fn();
  render(
    <MeContext.Provider value={me(role)}>
      <Onboarding projects={[project(1), project(2)]} onSettled={onSettled} />
    </MeContext.Provider>,
  );
  return { onSettled };
}

const stepStates = () =>
  Array.from(document.querySelectorAll(".onboarding-steps li")).map((li) =>
    li.classList.contains("is-done") ? "done" : li.className || "todo",
  );

describe("Onboarding（Issue #209）", () => {
  afterEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("サーバーのデータとブラウザの記録で、済みの手順を決める", async () => {
    writeFlag(1, FLAG_VIEWED_FINDINGS, true);
    const { onSettled } = setup("member", { uploads: 1, scan: "succeeded" });
    expect(await screen.findByRole("heading", { name: "はじめての監査" })).toBeTruthy();
    expect(stepStates()).toEqual(["done", "done", "done", "done", "is-current"]);
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("4");
    // 次の手順（レポート）への案内は、スキャンの検出結果を指す
    expect(screen.getByRole("link", { name: "検出結果を開く →" }).getAttribute("href")).toBe("#/scans/7");
    // onSettled は、チェックリストを描いたあとの useEffect で呼ぶ。見出しが出た時点ではまだ呼ばれていないことがあるので待つ（Issue #239）。
    await waitFor(() => expect(onSettled).toHaveBeenCalled());
  });

  it("失敗したスキャンは、済みにしない", async () => {
    setup("member", { uploads: 1, scan: "failed" });
    await screen.findByRole("heading", { name: "はじめての監査" });
    expect(stepStates()).toEqual(["done", "done", "is-current", "todo", "todo"]);
    expect(screen.getByRole("link", { name: "プロジェクトを開く →" }).getAttribute("href")).toBe("#/projects/2");
  });

  it("すべて済んだら、その旨を出す", async () => {
    writeFlag(1, FLAG_VIEWED_FINDINGS, true);
    writeFlag(1, FLAG_EXPORTED, true);
    setup("member", { uploads: 1, scan: "succeeded" });
    expect(await screen.findByText(/すべて済みました/)).toBeTruthy();
  });

  it("閉じたら記録し、出さない", async () => {
    setup("member");
    fireEvent.click(await screen.findByRole("button", { name: "閉じる" }));
    expect(screen.queryByRole("heading", { name: "はじめての監査" })).toBeNull();
    expect(readFlag(1, FLAG_ONBOARDING_DISMISSED)).toBe(true);
  });

  it("閲覧者には出さず、サーバーにも問い合わせない", async () => {
    const { onSettled } = setup("viewer");
    await waitFor(() => expect(onSettled).toHaveBeenCalled());
    expect(screen.queryByRole("heading", { name: "はじめての監査" })).toBeNull();
    expect(api.listUploads).not.toHaveBeenCalled();
  });

  it("問い合わせに失敗しても、チェックリストは出す", async () => {
    vi.spyOn(api, "listUploads").mockRejectedValue(new Error("x"));
    vi.spyOn(api, "listScans").mockRejectedValue(new Error("x"));
    render(
      <MeContext.Provider value={me("member")}>
        <Onboarding projects={[project(1)]} onSettled={() => {}} />
      </MeContext.Provider>,
    );
    expect(await screen.findByRole("heading", { name: "はじめての監査" })).toBeTruthy();
    expect(stepStates()[0]).toBe("done");
  });
});
