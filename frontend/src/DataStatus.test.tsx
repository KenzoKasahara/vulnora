import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type DataStatus } from "./api";
import { MeContext } from "./common";
import { DataStatusSection, StaleDataWarning, itemText } from "./DataStatus";
import { me } from "./test-utils";

const ok = { fetchedAt: "2026-11-23T00:00:00Z", state: "ok" } as const;
const fresh: DataStatus = { staleAfterDays: 7, trivyDb: ok, epss: ok, kev: ok, images: "ok", needsUpdate: false };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function renderAs(role: Parameters<typeof me>[0]) {
  return render(
    <MeContext.Provider value={me(role)}>
      <DataStatusSection />
    </MeContext.Provider>,
  );
}

describe("update-db で取得したデータの古さ（Issue #218）", () => {
  it("取得日時から何日たったかを出す", () => {
    const now = Date.parse("2026-11-24T12:00:00Z");
    expect(itemText({ fetchedAt: null, state: "missing" }, now)).toBe("未取得");
    expect(itemText({ fetchedAt: "2026-11-24T06:00:00Z", state: "ok" }, now)).toContain("（きょう）");
    expect(itemText({ fetchedAt: "2026-11-14T12:00:00Z", state: "stale" }, now)).toContain("（10日前）");
  });

  it("データが新しければ、プロジェクトの画面に警告を出さない", async () => {
    const get = vi.spyOn(api, "getDataStatus").mockResolvedValue(fresh);
    const { container } = render(<StaleDataWarning />);
    await vi.waitFor(() => expect(get).toHaveBeenCalled());
    await Promise.resolve();
    expect(container.textContent).toBe("");
  });

  it("古いデータがあれば、プロジェクトの画面で update-db を案内する", async () => {
    vi.spyOn(api, "getDataStatus").mockResolvedValue({
      ...fresh,
      trivyDb: { fetchedAt: "2026-11-01T00:00:00Z", state: "stale" },
      needsUpdate: true,
    });
    render(<StaleDataWarning />);
    expect((await screen.findByRole("status")).textContent).toContain("7 日を超えています");
    expect(screen.getByRole("status").textContent).toContain("vulnora update-db");
  });

  it("設定画面に、項目ごとの状態とイメージの有無を出す", async () => {
    vi.spyOn(api, "getDataStatus").mockResolvedValue({
      ...fresh,
      epss: { fetchedAt: "2026-11-01T00:00:00Z", state: "stale" },
      kev: { fetchedAt: null, state: "missing" },
      images: "missing",
      needsUpdate: true,
    });
    render(<DataStatusSection />);
    expect(await screen.findByText(/古くなっています/)).toBeTruthy();
    expect(screen.getByText("未取得")).toBeTruthy();
    expect(screen.getByText("足りないイメージがあります")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("取得していないか、古いデータがあります");
  });

  it("設定画面で、すべて新しければ警告を出さない", async () => {
    vi.spyOn(api, "getDataStatus").mockResolvedValue(fresh);
    render(<DataStatusSection />);
    expect(await screen.findByText("そろっています")).toBeTruthy();
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("更新は CLI だけで行う（Issue #244）", () => {
  it.each(["admin", "member", "viewer"] as const)("%s にも、画面から更新する操作を出さず、CLI のコマンドを案内する", async (role) => {
    vi.spyOn(api, "getDataStatus").mockResolvedValue({ ...fresh, kev: { fetchedAt: null, state: "missing" }, needsUpdate: true });
    renderAs(role);
    const hint = await screen.findByRole("status");
    expect(hint.textContent).toContain("vulnora update-db");
    expect(screen.queryByRole("button")).toBeNull();
  });
});
