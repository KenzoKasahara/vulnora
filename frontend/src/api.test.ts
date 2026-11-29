import { describe, expect, it, vi } from "vitest";
import { ApiError, api, PASSWORD_CHANGE_EVENT, UNAUTHORIZED_EVENT } from "./api";

// fetch を差し替え、呼ばれた引数と、返す応答を決める。テストは外に通信しない。
function stubFetch(res: Response) {
  const f = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => res);
  vi.stubGlobal("fetch", f);
  return f;
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("api の要求", () => {
  it("Cookie のセッションで、同じオリジンにだけ送る", async () => {
    const f = stubFetch(json(200, { setupRequired: false }));
    await expect(api.authStatus()).resolves.toEqual({ setupRequired: false });
    const [url, init] = f.mock.calls[0] ?? [];
    expect(url).toBe("/api/auth/status");
    expect(init?.credentials).toBe("same-origin");
    expect(init?.method).toBe("GET");
    expect(init?.body).toBeUndefined();
  });

  it("本文は JSON で送る", async () => {
    const f = stubFetch(json(200, { id: 1 }));
    await api.login("a@example.com", "pw", "123456");
    const [, init] = f.mock.calls[0] ?? [];
    expect(init?.method).toBe("POST");
    expect(init?.headers).toEqual({ "Content-Type": "application/json" });
    expect(JSON.parse(String(init?.body))).toEqual({ username: "a@example.com", password: "pw", code: "123456" });
  });

  it("サーバーのエラーは ApiError にし、利用者向けの文言を使う", async () => {
    stubFetch(json(400, { error: { code: "invalid_input", message: "名前が長すぎます", requestId: "r1" } }));
    const err = await api.authStatus().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 400, code: "invalid_input", message: "名前が長すぎます" });
  });

  it("JSON でないエラーでも落ちない", async () => {
    stubFetch(new Response("<html>bad gateway</html>", { status: 502 }));
    await expect(api.authStatus()).rejects.toMatchObject({ status: 502, code: "unknown", message: "エラー（502）" });
  });

  it.each([
    [401, "unauthorized", UNAUTHORIZED_EVENT],
    [403, "password_change_required", PASSWORD_CHANGE_EVENT],
  ])("%s %s で、画面を切り替えるイベントを送る", async (status, code, event) => {
    stubFetch(json(status, { error: { code, message: "x" } }));
    const seen = vi.fn();
    window.addEventListener(event, seen);
    try {
      await api.authStatus().catch(() => undefined);
    } finally {
      window.removeEventListener(event, seen);
    }
    expect(seen).toHaveBeenCalledTimes(1);
  });

  it("403 でも、パスワードの変更以外ではイベントを送らない", async () => {
    stubFetch(json(403, { error: { code: "forbidden", message: "権限がありません" } }));
    const seen = vi.fn();
    window.addEventListener(PASSWORD_CHANGE_EVENT, seen);
    window.addEventListener(UNAUTHORIZED_EVENT, seen);
    try {
      await api.authStatus().catch(() => undefined);
    } finally {
      window.removeEventListener(PASSWORD_CHANGE_EVENT, seen);
      window.removeEventListener(UNAUTHORIZED_EVENT, seen);
    }
    expect(seen).not.toHaveBeenCalled();
  });
});
