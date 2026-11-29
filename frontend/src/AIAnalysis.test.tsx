import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AIAnalysisPanel } from "./AIAnalysis";
import { type Analysis, type AnalysisStatus, api, type Me } from "./api";
import { MeContext } from "./common";
import { me } from "./test-utils";

function analysis(status: AnalysisStatus, provider = "local"): Analysis {
  return {
    id: 1,
    findingId: 9,
    promptVersion: 1,
    provider,
    model: "m",
    status,
    summary: "",
    impact: "",
    remediation: "",
    falsePositiveLikelihood: "",
    falsePositiveReason: "",
    evidence: [],
    evidenceDropped: 0,
    documentRefs: [],
    error: "",
    inputTokens: 0,
    outputTokens: 0,
    startedAt: null,
    finishedAt: null,
    createdAt: "2026-11-14T00:00:00Z",
  };
}

function list(items: Analysis[]) {
  return { items, total: items.length, offset: 0, limit: 5 };
}

function renderPanel(role: Me["role"]) {
  return render(
    <MeContext.Provider value={me(role)}>
      <AIAnalysisPanel findingId={9} />
    </MeContext.Provider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

// 解析の中止（Issue #140）。
describe("AIAnalysisPanel の中止", () => {
  it("解析中なら中止でき、中止すると状態を読み直す", async () => {
    vi.spyOn(api, "getExternalAISettings").mockRejectedValue(new Error("x"));
    const listAnalyses = vi
      .spyOn(api, "listAnalyses")
      .mockResolvedValueOnce(list([analysis("running")]))
      .mockResolvedValue(list([analysis("canceled")]));
    const cancel = vi.spyOn(api, "cancelFindingAnalyses").mockResolvedValue({ canceled: 1 });
    renderPanel("member");
    fireEvent.click(await screen.findByRole("button", { name: "中止" }));
    await vi.waitFor(() => expect(cancel).toHaveBeenCalledWith(9));
    expect(await screen.findByText("解析を中止しました。")).toBeTruthy();
    expect(listAnalyses).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("button", { name: "中止" })).toBeNull();
  });

  it("閲覧者には中止のボタンを出さない", async () => {
    vi.spyOn(api, "listAnalyses").mockResolvedValue(list([analysis("running")]));
    renderPanel("viewer");
    expect(await screen.findByText(/AI 解析中/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "中止" })).toBeNull();
  });

  it("外部 AI の解析を中止したら、送ったあとなら内容は送られていることを伝える", async () => {
    vi.spyOn(api, "getExternalAISettings").mockRejectedValue(new Error("x"));
    vi.spyOn(api, "listAnalyses").mockResolvedValue(list([analysis("canceled", "openai")]));
    renderPanel("member");
    expect(await screen.findByText(/内容は送られています/)).toBeTruthy();
  });
});
