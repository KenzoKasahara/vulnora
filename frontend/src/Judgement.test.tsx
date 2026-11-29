import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import { MeContext } from "./common";
import { JudgementPanel } from "./Judgement";
import { me } from "./test-utils";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("JudgementPanel", () => {
  it("判定の前に、ローカル LLM に渡すものと、コードの本文は渡さないことを正確に書く（Issue #240）", async () => {
    vi.spyOn(api, "listJudgements").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 5 });
    render(
      <MeContext.Provider value={me("member")}>
        <JudgementPanel findingId={9} currentPriority={1} onDone={() => {}} />
      </MeContext.Provider>,
    );
    await screen.findByText("まだ判定していません。");
    const text = (document.body.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain("構成図と検出結果（ルール、重大度、パスなど）を、この PC のローカル LLM に渡して判定します。");
    // ツールの説明文には、IaC のリソース名（対象のコードの中の名前）が入る。本文は渡さない。
    expect(text).toContain("コードの本文は含めません（ファイルパス、パッケージ名、IaC のリソース名は含みます）。");
    expect(text).not.toContain("コードは含めません。");
  });
});
