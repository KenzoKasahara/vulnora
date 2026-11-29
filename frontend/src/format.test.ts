import { afterEach, describe, expect, it, vi } from "vitest";
import type { Track } from "./api";
import {
  categoryGuide,
  categoryLabel,
  toggle,
  targetState,
  daysUntil,
  formatBytes,
  formatDate,
  formatDay,
  formatPercent,
  formatRelative,
  isActive,
  isOverdue,
  today,
} from "./format";

describe("formatPercent", () => {
  it.each([
    [0.5, "50.0%"],
    [0.01, "1.0%"],
    [0.0042, "0.42%"],
    [0, "0.00%"],
  ])("%s は %s", (v, want) => {
    expect(formatPercent(v)).toBe(want);
  });
});

describe("formatBytes", () => {
  it.each([
    [0, "0 B"],
    [1023, "1023 B"],
    [1024, "1.0 KB"],
    [1536, "1.5 KB"],
    [1024 ** 2, "1.0 MB"],
    [2 * 1024 ** 3, "2.0 GB"],
    [5 * 1024 ** 4, "5120.0 GB"],
  ])("%s は %s", (n, want) => {
    expect(formatBytes(n)).toBe(want);
  });
});

describe("formatDate", () => {
  it("値が無ければ —", () => {
    expect(formatDate(null)).toBe("—");
    expect(formatDate("")).toBe("—");
  });
});

describe("isActive", () => {
  it.each([
    ["queued", true],
    ["running", true],
    ["succeeded", false],
    ["partial", false],
    ["failed", false],
  ] as const)("%s は %s", (s, want) => {
    expect(isActive(s)).toBe(want);
  });
});

describe("isOverdue", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  const track = (status: Track["status"], dueOn: string) => ({ status, dueOn }) as Track;

  it.each([
    ["期限を過ぎた未対応", track("open", "2026-11-12"), true],
    ["期限を過ぎた対応中", track("in_progress", "2026-11-12"), true],
    ["期限が今日", track("open", "2026-11-13"), false],
    ["期限が先", track("open", "2026-12-01"), false],
    ["期限を過ぎても修正済み", track("fixed", "2026-11-01"), false],
    ["期限を過ぎても例外", track("accepted", "2026-11-01"), false],
    ["期限が無い", track("open", ""), false],
    ["追跡が無い", null, false],
  ])("%s", (_, t, want) => {
    vi.useFakeTimers({ now: new Date(2026, 10, 13, 9, 0, 0) });
    expect(today()).toBe("2026-11-13");
    expect(isOverdue(t)).toBe(want);
  });
});

describe("formatRelative", () => {
  const now = Date.parse("2026-11-13T12:00:00Z");
  it.each([
    ["2026-11-13T11:59:30Z", "たった今"],
    ["2026-11-13T11:15:00Z", "45分前"],
    ["2026-11-13T09:00:00Z", "3時間前"],
    ["2026-11-10T12:00:00Z", "3日前"],
  ])("%s は %s", (iso, want) => {
    expect(formatRelative(iso, now)).toBe(want);
  });

  it("1週間より前は日付", () => {
    expect(formatRelative("2026-10-01T12:00:00Z", now)).toMatch(/^2026\/10\/0[12]$/);
  });

  it("値が無ければ —", () => {
    expect(formatRelative(null, now)).toBe("—");
  });
});

describe("formatDay", () => {
  it("区切りを / にする", () => {
    expect(formatDay("2027-03-31")).toBe("2027/03/31");
    expect(formatDay("")).toBe("");
  });
});

describe("targetState", () => {
  it.each([
    ["", "none", "未設定"],
    ["2027-03-31", "ok", "あと138日"],
    ["2026-12-01", "ok", "あと18日"],
    ["2026-11-20", "soon", "あと7日"],
    ["2026-11-13", "soon", "今日"],
    ["2026-11-12", "overdue", "1日超過"],
  ])("%s", (ymd, tone, label) => {
    expect(targetState(ymd, "2026-11-13")).toEqual({ tone, label });
  });
});

describe("daysUntil", () => {
  it("夏時間などに左右されず、暦の日数を返す", () => {
    expect(daysUntil("2027-11-13", "2026-11-13")).toBe(365);
    expect(daysUntil("bad", "2026-11-13")).toBeNull();
  });
});

describe("toggle（Issue #116）", () => {
  const order = [0, 1, 2, 3];
  it.each([
    { name: "加える", selected: [], value: 2, want: [2] },
    { name: "並びは order にそろえる", selected: [3], value: 0, want: [0, 3] },
    { name: "外す", selected: [0, 2, 3], value: 2, want: [0, 3] },
    { name: "最後の1つを外す", selected: [1], value: 1, want: [] },
  ])("$name", ({ selected, value, want }) => {
    expect(toggle(selected, value, order)).toEqual(want);
  });
});

describe("categoryGuide（Issue #280）", () => {
  it("種別ごとに1つずつあり、どの項目も空でない", () => {
    expect(categoryGuide.map((g) => g.category).sort()).toEqual(Object.keys(categoryLabel).sort());
    for (const g of categoryGuide) {
      for (const v of [g.name, g.tool, g.finds, g.firstStep, g.caution]) expect(v.trim()).not.toBe("");
    }
  });
});
