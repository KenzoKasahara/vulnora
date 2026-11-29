import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type Diagram, type Me } from "./api";
import { MeContext } from "./common";
import { DiagramSection } from "./Diagram";
import { me } from "./test-utils";

const diagram: Diagram = {
  id: 3,
  projectId: 1,
  origin: "upload",
  mermaid: "flowchart LR\n  a --> b",
  inferred: false,
  sourcePath: "",
  hasImage: false,
  model: "",
  createdAt: "2026-11-26T00:00:00Z",
  updatedAt: "2026-11-26T00:00:00Z",
};

// Mermaid の描画は jsdom では動かないので、図そのものは試さない。
vi.mock("mermaid", () => ({ default: { initialize: vi.fn(), render: vi.fn().mockRejectedValue(new Error("no render")) } }));

function renderWith(d: Diagram | null, role: Me["role"] = "member") {
  vi.spyOn(api, "getDiagram").mockResolvedValue(d);
  return render(
    <MeContext.Provider value={me(role)}>
      <DiagramSection projectId={1} hasUploads />
    </MeContext.Provider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("DiagramSection の用意するメニュー（Issue #228）", () => {
  it("構成図が無いときは、メニューを開いたまま出し、登録済みの印は出さない", async () => {
    renderWith(null);
    await screen.findByText(/まだ構成図がありません/);
    const find = screen.getByRole("button", { name: "リポジトリにある図を探す" });
    expect(find.closest("details")).toBeNull();
    expect(screen.queryByText("登録済み")).toBeNull();
    expect(screen.queryByText("別の構成図に置き換える")).toBeNull();
  });

  it("構成図が登録済みのときは、登録済みの印を出し、置き換えのメニューを折りたたむ", async () => {
    renderWith(diagram);
    expect(await screen.findByText("登録済み")).toBeTruthy();
    const summary = screen.getByText("別の構成図に置き換える");
    const details = summary.closest("details");
    expect(details).not.toBeNull();
    expect(details?.open).toBe(false);
    // 用意する操作は、折りたたんだ中にある。
    const find = screen.getByRole("button", { name: "リポジトリにある図を探す", hidden: true });
    expect(details?.contains(find)).toBe(true);
  });

  it("閲覧者には、登録済みの印だけを出し、置き換えのメニューは出さない", async () => {
    renderWith(diagram, "viewer");
    expect(await screen.findByText("登録済み")).toBeTruthy();
    expect(screen.queryByText("別の構成図に置き換える")).toBeNull();
  });
});
