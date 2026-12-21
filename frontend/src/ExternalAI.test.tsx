import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiError, api, type ExternalAISettings, type ExternalPreview, type Me } from "./api";
import { MeContext } from "./common";
import { ExternalAIAction, ExternalPreviewDialog } from "./ExternalAI";
import { me } from "./test-utils";

const preview: ExternalPreview = {
  transmission: {
    id: 7,
    projectId: 1,
    findingId: 9,
    analysisId: null,
    userId: 1,
    provider: "anthropic",
    model: "claude-opus-5-5",
    classification: "C1",
    sendLevel: "snippet",
    status: "previewed",
    payloadSha256: "x",
    payloadBytes: 1024,
    estimatedTokens: 900,
    inputTokens: 0,
    outputTokens: 0,
    error: "",
    expiresAt: "2026-11-13T00:15:00Z",
    confirmedAt: null,
    sentAt: null,
    createdAt: "2026-11-13T00:00:00Z",
  },
  system: "システム指示",
  user: '<img src=x onerror="window.__pwned=1"> eval(input())',
};

const settings: ExternalAISettings = {
  enabled: true,
  configured: true,
  provider: "anthropic",
  model: "claude-opus-5-5",
  providers: ["openai", "anthropic"],
  apiKeySaved: true,
  apiKeyStore: "keyring",
  limits: { maxTokensPerRequest: 4000, maxRequestsPerDay: 20, today: { requests: 0, pending: 0, inputTokens: 0, outputTokens: 0 } },
};

function renderDialog(apiKeySaved: boolean, onQueued = vi.fn()) {
  return render(<ExternalPreviewDialog findingId={9} preview={preview} apiKeySaved={apiKeySaved} onClose={() => {}} onQueued={onQueued} />);
}

describe("ExternalPreviewDialog", () => {
  it("送る内容をテキストのまま見せる（HTML にしない）", () => {
    const { container } = renderDialog(true);
    expect(screen.getByText(/eval\(input\(\)\)/).textContent).toContain('<img src=x onerror="window.__pwned=1">');
    expect(container.querySelector("img")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(screen.getByText("anthropic / claude-opus-5-5")).toBeTruthy();
  });

  it("送る前の注意に、そのまま送られることと、伏せてある値の範囲と、確かめることを出す（Issue #238）", () => {
    renderDialog(true);
    expect(screen.getByText("下の内容が、そのまま外部の AI に送られます。")).toBeTruthy();
    const items = within(screen.getByRole("list", { name: "送る前の注意" })).getAllByRole("listitem");
    expect(items[0]?.textContent).toContain("password などのキー名に代入した値だけです");
    expect(items[1]?.textContent).toContain("顧客のコードや情報が含まれていないかを確かめてください");
  });

  it("API キーを保存してあれば、キーを渡さずに確認する", async () => {
    const confirm = vi.spyOn(api, "confirmExternalPreview").mockResolvedValue({} as never);
    const onQueued = vi.fn();
    renderDialog(true, onQueued);
    expect(screen.queryByLabelText(/API キー/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "この内容を送る" }));
    await vi.waitFor(() => expect(onQueued).toHaveBeenCalled());
    expect(confirm).toHaveBeenCalledWith(9, 7, undefined);
  });

  it("API キーが無ければ入力を求め、その送信にだけ使う", async () => {
    const confirm = vi
      .spyOn(api, "confirmExternalPreview")
      .mockRejectedValueOnce(new ApiError(409, "api_key_required", "外部 AI の API キーがありません"))
      .mockResolvedValue({} as never);
    const onQueued = vi.fn();
    renderDialog(true, onQueued); // 保存してあるはずが、消えていた
    fireEvent.click(screen.getByRole("button", { name: "この内容を送る" }));
    const input = (await screen.findByLabelText(/API キー（保存しません/)) as HTMLInputElement;
    expect(input.type).toBe("password");
    fireEvent.change(input, { target: { value: "sk-test-8e1f0c3a7d92b5460c" } });
    fireEvent.click(screen.getByRole("button", { name: "この内容を送る" }));
    await vi.waitFor(() => expect(onQueued).toHaveBeenCalled());
    expect(confirm).toHaveBeenLastCalledWith(9, 7, "sk-test-8e1f0c3a7d92b5460c");
  });
});

describe("ExternalAIAction", () => {
  it.each([
    ["admin", settings, true],
    ["member", settings, true],
    ["viewer", settings, false],
    ["member", { ...settings, enabled: false }, false],
    ["member", { ...settings, configured: false }, false],
  ] as const)("%s に、送るボタンを出すか（%#）", async (role: Me["role"], s, shown) => {
    const get = vi.spyOn(api, "getExternalAISettings").mockResolvedValue(s);
    render(
      <MeContext.Provider value={me(role)}>
        <ExternalAIAction findingId={9} disabled={false} onQueued={() => {}} />
      </MeContext.Provider>,
    );
    if (role !== "viewer") await vi.waitFor(() => expect(get).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByRole("button", { name: "外部 AI に送る…" }) !== null).toBe(shown);
  });
});
