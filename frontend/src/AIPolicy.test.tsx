import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api, type ExternalAISettings, type Me, type Project, type Transmission } from "./api";
import { AIPolicySection, ExternalAISection, allowedLevels } from "./AIPolicy";
import { MeContext } from "./common";
import { me } from "./test-utils";

const project: Project = {
  id: 1,
  name: "p",
  targetDate: "",
  targetOverdue: false,
  classification: "C3",
  sendLevel: "none",
  createdAt: "2026-11-13T00:00:00Z",
  updatedAt: "2026-11-13T00:00:00Z",
};

const transmission: Transmission = {
  id: 3,
  projectId: 1,
  findingId: 9,
  analysisId: null,
  userId: 1,
  provider: "openai",
  model: "m",
  classification: "C1",
  sendLevel: "snippet",
  status: "failed",
  payloadSha256: "x",
  payloadBytes: 2048,
  estimatedTokens: 500,
  inputTokens: 0,
  outputTokens: 0,
  error: '<img src=x onerror="window.__pwned=1">',
  expiresAt: "2026-11-13T00:15:00Z",
  confirmedAt: null,
  sentAt: null,
  createdAt: "2026-11-13T00:00:00Z",
};

function renderAs(role: Me["role"], items: Transmission[] = []) {
  vi.spyOn(api, "listTransmissions").mockResolvedValue({ items, total: items.length, offset: 0, limit: 20 } as never);
  return render(
    <MeContext.Provider value={me(role)}>
      <AIPolicySection project={project} onSaved={() => {}} />
    </MeContext.Provider>,
  );
}

describe("allowedLevels", () => {
  it.each([
    ["C3", ["none"]],
    ["C2", ["none", "metadata", "snippet"]],
    ["C1", ["none", "metadata", "snippet"]],
    ["C0", ["none", "metadata", "snippet", "full"]],
  ] as const)("%s で選べる送信レベル", (c, want) => {
    expect(allowedLevels(c)).toEqual(want);
  });
});

describe("AIPolicySection", () => {
  it.each([
    ["admin", true],
    ["member", false],
    ["viewer", false],
  ] as const)("%s に、機密区分の変更を出すか: %s", async (role, can) => {
    renderAs(role);
    await screen.findByText(/外部 AI に送った記録はありません/);
    expect(screen.queryByRole("button", { name: "変更" }) !== null).toBe(can);
  });

  it("区分を C3 にすると、送信レベルは送信しないだけになる", async () => {
    renderAs("admin");
    fireEvent.click(await screen.findByRole("button", { name: "変更" }));
    fireEvent.change(screen.getByLabelText("機密区分"), { target: { value: "C0" } });
    fireEvent.change(screen.getByLabelText("送信レベル"), { target: { value: "full" } });
    fireEvent.change(screen.getByLabelText("機密区分"), { target: { value: "C3" } });
    const level = screen.getByLabelText("送信レベル") as HTMLSelectElement;
    expect(level.value).toBe("none");
    expect(Array.from(level.options).map((o) => o.value)).toEqual(["none"]);
  });

  it("送信ログの文字は HTML にしない", async () => {
    const { container } = renderAs("viewer", [transmission]);
    await screen.findByText("#9");
    expect(container.querySelector("img")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});

const external: ExternalAISettings = {
  enabled: true,
  configured: true,
  provider: "openai",
  model: "m",
  providers: ["openai", "anthropic"],
  apiKeySaved: false,
  apiKeyStore: "keyring",
  limits: {
    maxTokensPerRequest: 4000,
    maxRequestsPerDay: 20,
    today: { requests: 3, pending: 1, inputTokens: 1200, outputTokens: 900 },
  },
};

describe("ExternalAISection", () => {
  it("きょうの使用量と上限を表示し、上限を数値で保存する", async () => {
    vi.spyOn(api, "getExternalAISettings").mockResolvedValue(external);
    const put = vi.spyOn(api, "putExternalAISettings").mockResolvedValue({
      ...external,
      limits: { ...external.limits, maxTokensPerRequest: 8000, maxRequestsPerDay: 5 },
    });
    render(
      <MeContext.Provider value={me("admin")}>
        <ExternalAISection />
      </MeContext.Provider>,
    );
    expect(await screen.findByText(/きょうの使用量: 3 \/ 20 回/)).toBeTruthy();
    expect(screen.getByText(/送信待ち 1 件/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/1回あたりの最大トークン数/), { target: { value: "8000" } });
    fireEvent.change(screen.getByLabelText(/1日の最大リクエスト数/), { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByText("保存しました")).toBeTruthy();
    expect(put).toHaveBeenCalledWith({ maxTokensPerRequest: 8000, maxRequestsPerDay: 5 });
  });

  it("整数でない上限は送らない", async () => {
    vi.spyOn(api, "getExternalAISettings").mockResolvedValue(external);
    const put = vi.spyOn(api, "putExternalAISettings");
    render(
      <MeContext.Provider value={me("admin")}>
        <ExternalAISection />
      </MeContext.Provider>,
    );
    fireEvent.change(await screen.findByLabelText(/1日の最大リクエスト数/), { target: { value: "2.5" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByText("上限は整数で入力してください")).toBeTruthy();
    expect(put).not.toHaveBeenCalled();
  });
});

describe("ExternalProviderForm", () => {
  it("API キーを保存しても、画面に値を出さない", async () => {
    vi.spyOn(api, "getExternalAISettings").mockResolvedValue(external);
    const put = vi.spyOn(api, "putExternalAPIKey").mockResolvedValue({ ...external, apiKeySaved: true });
    const { container } = render(
      <MeContext.Provider value={me("admin")}>
        <ExternalAISection />
      </MeContext.Provider>,
    );
    expect(await screen.findByText(/未保存（送るときに入力します）/)).toBeTruthy();
    const input = screen.getByLabelText(/API キー（OS の資格情報ストアに保存します/) as HTMLInputElement;
    expect(input.type).toBe("password");
    fireEvent.change(input, { target: { value: "sk-test-5c2e9a17b04d83f6e2" } });
    fireEvent.click(screen.getByRole("button", { name: "API キーを保存" }));
    expect(await screen.findByText("API キーを保存しました")).toBeTruthy();
    expect(put).toHaveBeenCalledWith("openai", "sk-test-5c2e9a17b04d83f6e2");
    expect(screen.getByText(/保存済み/)).toBeTruthy();
    expect(input.value).toBe("");
    expect(container.textContent).not.toContain("sk-test");
  });

  it("保存先に合わせて説明を変える（Issue #445）", async () => {
    vi.spyOn(api, "getExternalAISettings").mockResolvedValue({ ...external, apiKeyStore: "sealed" });
    render(
      <MeContext.Provider value={me("admin")}>
        <ExternalAISection />
      </MeContext.Provider>,
    );
    expect(await screen.findByLabelText(/API キー（このサーバーの鍵で暗号化して DB に保存します/)).toBeTruthy();
    expect(screen.getByText(/鍵も DB と一緒にバックアップしてください/)).toBeTruthy();
    expect(screen.queryByText(/OS の資格情報ストア/)).toBeNull();
  });

  it("保存先が無ければ、入力欄を出さない", async () => {
    vi.spyOn(api, "getExternalAISettings").mockResolvedValue({ ...external, apiKeyStore: "none" });
    render(
      <MeContext.Provider value={me("admin")}>
        <ExternalAISection />
      </MeContext.Provider>,
    );
    expect(await screen.findByText(/API キーの保存先がありません/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "API キーを保存" })).toBeNull();
  });
});
