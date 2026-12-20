import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type AuditLog } from "./api";
import { AuditLogSection, toFilter } from "./AuditLog";

function log(over: Partial<AuditLog>): AuditLog {
  return {
    id: 1,
    createdAt: "2026-12-01T00:00:00Z",
    action: "auth.login",
    targetType: "user",
    targetId: 1,
    detail: "",
    userId: 1,
    username: "a@example.com",
    ...over,
  };
}

beforeEach(() => {
  // テストは外に通信しない。
  vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
  vi.spyOn(api, "listUsers").mockResolvedValue({
    items: [
      { id: 2, username: "b@example.com", role: "member", disabled: false, mustChangePassword: false, totpEnabled: false, createdAt: "" },
    ],
    total: 1,
    offset: 0,
    limit: 1,
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("監査ログ（Issue #332）", () => {
  it("取り込んだ内容を HTML にせず、文字として出す", async () => {
    vi.spyOn(api, "listAuditLogs").mockResolvedValue({
      items: [log({ id: 3, action: "project.update", targetType: "project", detail: '<img src=x onerror="alert(1)">name' })],
      total: 1,
      offset: 0,
      limit: 100,
    });
    const { container } = render(<AuditLogSection />);
    expect(await screen.findByText('<img src=x onerror="alert(1)">name')).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("project #1")).toBeTruthy();
  });

  it("操作した人を出す。消した利用者と、利用者によらない操作も分かるようにする", async () => {
    vi.spyOn(api, "listAuditLogs").mockResolvedValue({
      items: [
        log({ id: 3, userId: null, username: null, action: "settings.secret_key_rotate", targetType: "settings", targetId: 0 }),
        log({ id: 2, userId: 9, username: null }),
        log({ id: 1 }),
      ],
      total: 3,
      offset: 0,
      limit: 100,
    });
    render(<AuditLogSection />);
    const rows = (await screen.findAllByRole("row")).slice(1);
    const row = (i: number) => rows[i] as HTMLElement;
    expect(within(row(0)).getByText("システム")).toBeTruthy();
    // 番号を持たない対象は、種類だけを出す。
    expect(within(row(0)).getByText("settings")).toBeTruthy();
    expect(within(row(1)).getByText("削除済みの利用者")).toBeTruthy();
    expect(within(row(2)).getByText("a@example.com")).toBeTruthy();
  });

  it("絞り込みを API に渡す。終わりの日はその日を含める", async () => {
    const spy = vi.spyOn(api, "listAuditLogs").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 100 });
    render(<AuditLogSection />);
    await screen.findByText("該当する記録はありません。");
    await screen.findByRole("option", { name: "b@example.com" });
    const from = screen.getByLabelText("始めの日");
    const to = screen.getByLabelText("終わりの日");
    fireEvent.change(from, { target: { value: "2026-12-01" } });
    fireEvent.change(to, { target: { value: "2026-12-01" } });
    fireEvent.change(screen.getByLabelText("操作の種類"), { target: { value: "auth." } });
    fireEvent.change(screen.getByLabelText("利用者"), { target: { value: "2" } });
    fireEvent.click(screen.getByRole("button", { name: "絞り込む" }));
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(2));
    expect(spy).toHaveBeenLastCalledWith(
      {
        from: new Date("2026-12-01T00:00:00").toISOString(),
        to: new Date("2026-12-02T00:00:00").toISOString(),
        action: "auth.",
        userId: 2,
      },
      0,
      100,
    );
  });

  it("始めの日が終わりの日より後なら、API を呼ばずに理由を出す", async () => {
    const spy = vi.spyOn(api, "listAuditLogs").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 100 });
    render(<AuditLogSection />);
    await screen.findByText("該当する記録はありません。");
    const from = screen.getByLabelText("始めの日");
    const to = screen.getByLabelText("終わりの日");
    fireEvent.change(from, { target: { value: "2026-12-02" } });
    fireEvent.change(to, { target: { value: "2026-12-01" } });
    fireEvent.click(screen.getByRole("button", { name: "絞り込む" }));
    expect(await screen.findByText(/始めの日は、終わりの日と同じか/)).toBeTruthy();
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("「さらに表示」で次のページを足す", async () => {
    const spy = vi
      .spyOn(api, "listAuditLogs")
      .mockResolvedValueOnce({ items: [log({ id: 2, action: "auth.logout" })], total: 2, offset: 0, limit: 100 })
      .mockResolvedValueOnce({ items: [log({ id: 1, action: "auth.login" })], total: 2, offset: 1, limit: 100 });
    render(<AuditLogSection />);
    fireEvent.click(await screen.findByRole("button", { name: "さらに表示" }));
    expect(await screen.findByText("auth.login")).toBeTruthy();
    expect(screen.getByText("auth.logout")).toBeTruthy();
    expect(spy).toHaveBeenLastCalledWith({}, 1, 100);
    expect(screen.queryByRole("button", { name: "さらに表示" })).toBeNull();
  });
});

describe("toFilter", () => {
  it("空の項目は送らない", () => {
    expect(toFilter("", "", "", "")).toEqual({ from: undefined, to: undefined, action: undefined, userId: undefined });
  });
});
