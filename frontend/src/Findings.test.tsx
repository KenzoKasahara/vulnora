import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type ScanDiff, type ScanRun } from "./api";
import { MeContext } from "./common";
import { Findings } from "./Findings";
import { me } from "./test-utils";

const scan = {
  id: 12,
  projectId: 1,
  status: "succeeded",
  error: "",
  startedAt: "2026-11-13T00:00:00Z",
  finishedAt: "2026-11-13T00:01:00Z",
  createdAt: "2026-11-13T00:00:00Z",
  tasks: [],
  counts: { p0: 1, p1: 2, p2: 3, p3: 4, total: 10 },
  epssDate: "",
  kevVersion: "",
  epssThreshold: null,
  kind: "scan",
  baseRunId: null,
  hasSbom: false,
  scope: null,
} as ScanRun;

function setup(
  items: unknown[] = [],
  scanOverride: Partial<ScanRun> = {},
  diff: ScanDiff = { previousScanId: 11, new: 0, missing: 0, outOfScope: 0 },
) {
  vi.spyOn(api, "getScan").mockResolvedValue({ ...scan, ...scanOverride });
  vi.spyOn(api, "getDiff").mockResolvedValue(diff);
  vi.spyOn(api, "listMissing").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 100, previousScanId: 11 } as never);
  const list = vi.spyOn(api, "listFindings").mockResolvedValue({ items, total: items.length, offset: 0, limit: 100 } as never);
  // 閲覧者で描く（AI の一括解析のバーを出さず、絞り込みだけを試す）。
  render(
    <MeContext.Provider value={me("viewer")}>
      <Findings scanId={12} />
    </MeContext.Provider>,
  );
  return list;
}

const lastQuery = (list: ReturnType<typeof setup>) => list.mock.calls[list.mock.calls.length - 1]?.[1];

const pressed = (group: string, name: string) =>
  within(screen.getByRole("group", { name: group }))
    .getByRole("button", { name })
    .getAttribute("aria-pressed");

describe("Findings の絞り込み", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("同じ項目で複数の値を選べ、並びは選んだ順によらない（Issue #116）", async () => {
    const list = setup();
    await screen.findByTitle("P1 で絞り込む");
    const kind = within(screen.getByRole("group", { name: "種別" }));
    fireEvent.click(kind.getByRole("button", { name: "Secrets" }));
    fireEvent.click(kind.getByRole("button", { name: "SAST" }));
    const prio = within(screen.getByRole("group", { name: "優先度" }));
    fireEvent.click(prio.getByRole("button", { name: "P2" }));
    fireEvent.click(prio.getByRole("button", { name: "P0" }));
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ category: "sast,secrets", priority: "0,2", offset: 0 }));
    expect(pressed("種別", "SAST")).toBe("true");
    expect(pressed("種別", "SCA")).toBe("false");

    // もう一度押すと外れる
    fireEvent.click(kind.getByRole("button", { name: "SAST" }));
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ category: "secrets", priority: "0,2" }));
  });

  it("優先度のタイルと優先度のボタンは同じ選択を表す", async () => {
    const list = setup();
    fireEvent.click(await screen.findByTitle("P1 で絞り込む"));
    fireEvent.click(screen.getByTitle("P3 で絞り込む"));
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ priority: "1,3" }));
    expect(pressed("優先度", "P1")).toBe("true");
    expect(pressed("優先度", "P3")).toBe("true");

    fireEvent.click(within(screen.getByRole("group", { name: "優先度" })).getByRole("button", { name: "P1" }));
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ priority: "3" }));
    expect(screen.getByTitle("P1 で絞り込む").getAttribute("aria-pressed")).toBe("false");
  });
});

describe("Findings の絞り込みの解除（Issue #112）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("絞り込みが無いときは押せない", async () => {
    setup();
    const button = await screen.findByRole("button", { name: /絞り込みを解除/ });
    expect((button as HTMLButtonElement).disabled).toBe(true);
  });

  it("すべての絞り込みを外し、1ページ目から取り直す", async () => {
    const list = setup();
    await screen.findByTitle("P1 で絞り込む");
    fireEvent.click(within(screen.getByRole("group", { name: "種別" })).getByRole("button", { name: "SCA" }));
    fireEvent.click(within(screen.getByRole("group", { name: "対応状況" })).getByRole("button", { name: "未対応" }));
    fireEvent.click(within(await screen.findByRole("group", { name: "前回から" })).getByRole("button", { name: "新規だけ" }));
    fireEvent.click(screen.getByTitle("P1 で絞り込む"));

    const button = screen.getByRole("button", { name: /絞り込みを解除/ });
    expect(button.textContent).toContain("4"); // 絞り込んでいる項目の数
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ category: "sca", priority: "1", status: "open", change: "new" }));

    fireEvent.click(button);
    await waitFor(() => expect(lastQuery(list)).toMatchObject({ category: "", priority: "", status: "", change: "", offset: 0 }));
    expect(pressed("種別", "SCA")).toBe("false");
    expect(pressed("前回から", "新規だけ")).toBe("false");
    expect(screen.getByTitle("P1 で絞り込む").getAttribute("aria-pressed")).toBe("false");
    expect((button as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("検出の詳細（Issue #118）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("「AI の提案」を、対応状況より上に置く", async () => {
    vi.spyOn(api, "listAnalyses").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 5 } as never);
    vi.spyOn(api, "listJudgements").mockResolvedValue({ items: [], total: 0, offset: 0, limit: 5 } as never);
    setup([
      {
        id: 5,
        scanRunId: 12,
        tool: "semgrep",
        category: "sast",
        ruleId: "r1",
        title: "SQL インジェクション",
        message: "",
        severity: "high",
        priority: 1,
        filePath: "a.go",
        startLine: 3,
        endLine: null,
        packageName: "",
        installedVersion: "",
        fixedVersion: "",
        cveId: "",
        referenceUrl: "",
        epss: null,
        kev: false,
        priorityBoost: "",
        aiStatus: "",
        suggestedPriority: null,
        isNew: false,
        effectivePriority: 1,
        track: null,
      },
    ]);
    fireEvent.click(await screen.findByText("SQL インジェクション"));

    const detail = await screen.findByRole("complementary", { name: "検出の詳細" });
    const headings = within(detail)
      .getAllByRole("heading", { level: 3 })
      .map((h) => h.textContent);
    expect(headings.indexOf("AI の提案")).toBeGreaterThanOrEqual(0);
    expect(headings.indexOf("AI の提案")).toBeLessThan(headings.indexOf("対応状況"));
  });
});

describe("レポートの出力（Issue #120）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each([
    { format: "md", busy: "出力中…" },
    { format: "pdf", busy: "変換中…" },
  ] as const)("ボタンは1つで、選んだ形式（$format）で出力する", async ({ format, busy }) => {
    let finish: () => void = () => undefined;
    const download = vi.spyOn(api, "downloadReport").mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve;
        }),
    );
    setup();
    const select = (await screen.findByLabelText("出力の形式")) as HTMLSelectElement;
    expect(screen.getAllByRole("button", { name: /レポートを出力/ })).toHaveLength(1);
    fireEvent.change(select, { target: { value: format } });
    fireEvent.click(screen.getByRole("button", { name: /レポートを出力/ }));

    expect(download).toHaveBeenCalledWith(12, format);
    const button = await screen.findByRole("button", { name: busy });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(select.disabled).toBe(true);

    finish();
    await screen.findByRole("button", { name: /レポートを出力/ });
    expect(select.disabled).toBe(false);
  });
});

describe("SBOM の出力（Issue #122）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("SBOM の無いスキャンでは、形式に出さない", async () => {
    setup();
    const select = (await screen.findByLabelText("出力の形式")) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(["md", "pdf"]);
  });

  it("SBOM を選ぶと、SBOM をダウンロードする", async () => {
    const sbom = vi.spyOn(api, "downloadSBOM").mockResolvedValue();
    const report = vi.spyOn(api, "downloadReport").mockResolvedValue();
    setup([], { hasSbom: true });
    const select = (await screen.findByLabelText("出力の形式")) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(["md", "pdf", "cyclonedx", "spdx"]);
    fireEvent.change(select, { target: { value: "cyclonedx" } });
    fireEvent.click(screen.getByRole("button", { name: /SBOM を出力/ }));
    await waitFor(() => expect(sbom).toHaveBeenCalledWith(12, "cyclonedx"));
    expect(report).not.toHaveBeenCalled();
  });

  it("SPDX を選ぶと、SPDX でダウンロードする（Issue #126）", async () => {
    const sbom = vi.spyOn(api, "downloadSBOM").mockResolvedValue();
    setup([], { hasSbom: true });
    const select = (await screen.findByLabelText("出力の形式")) as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "spdx" } });
    fireEvent.click(screen.getByRole("button", { name: /SBOM を出力/ }));
    await waitFor(() => expect(sbom).toHaveBeenCalledWith(12, "spdx"));
  });
});

describe("Findings のスキャンの条件（Issue #248）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("条件で絞ったスキャンは条件を省かずに出し、比べなかった前回の検出の件数を出す", async () => {
    const exclude = ["a/", "b/", "c/", "d/", "<img src=x onerror=alert(1)>"];
    setup(
      [],
      { scope: { include: ["src/"], exclude, tools: ["sast", "secrets"] } },
      { previousScanId: 11, new: 1, missing: 2, outOfScope: 3 },
    );
    expect(await screen.findByText(/このスキャンは、スキャンの条件で対象を絞っています/)).toBeTruthy();
    for (const p of ["src/", ...exclude]) expect(screen.getByText(p)).toBeTruthy();
    expect(screen.getByText("SAST、Secrets")).toBeTruthy();
    expect(document.querySelector(".scope-note img")).toBeNull();
    expect(await screen.findByText(/今回の条件の外にあるため比べなかったもの 3件/)).toBeTruthy();
  });

  it("形のおかしい条件の記録は、読めないと出す", async () => {
    setup([], { scope: { include: "x" } as never });
    expect(await screen.findByText("このスキャンで使った条件の記録を読めません。")).toBeTruthy();
  });

  it("条件のないスキャンには出さない", async () => {
    setup([], { scope: null });
    await screen.findByTitle("P1 で絞り込む");
    expect(screen.queryByText(/スキャンの条件で対象を絞っています/)).toBeNull();
    expect(screen.queryByText(/比べなかったもの/)).toBeNull();
  });
});

describe("Findings の種別の見方（Issue #280）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("4つの種別の検出対象と、まずすることを出す。SAST が最小ルールだけであることも伝える", async () => {
    setup();
    const summary = await screen.findByText("種別の見方");
    const legend = summary.closest("details");
    expect(legend).toBeTruthy();
    const text = legend?.textContent ?? "";
    for (const name of ["SAST（コードの静的解析）", "SCA（依存ライブラリ）", "IaC（インフラの定義）", "Secrets（シークレット）"]) {
      expect(text).toContain(name);
    }
    expect(text).toContain("同梱の最小ルールだけを使い");
    expect(text).toContain("0件でもコードに問題がないとは限らない");
    expect(text).toContain("無効にして発行し直す");
    expect(legend?.querySelectorAll(":scope > ul > li").length).toBe(4);
  });
});
