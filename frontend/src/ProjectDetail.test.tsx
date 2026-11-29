import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, type Project, type ScanRun, type ScanScope } from "./api";
import { MeContext } from "./common";
import { ProjectDetail } from "./ProjectDetail";
import { me } from "./test-utils";

const project = {
  id: 1,
  name: "p",
  targetDate: "",
  targetOverdue: false,
  classification: "C3",
  sendLevel: "none",
  createdAt: "2026-11-01T00:00:00Z",
  updatedAt: "2026-11-01T00:00:00Z",
} as Project;

const scan = (id: number) =>
  ({
    id,
    projectId: 1,
    status: "succeeded",
    error: "",
    startedAt: "2026-11-13T00:00:00Z",
    finishedAt: "2026-11-13T00:01:00Z",
    createdAt: "2026-11-13T00:00:00Z",
    tasks: [],
    counts: { p0: 0, p1: 0, p2: 0, p3: 0, total: 0 },
    epssDate: "",
    kevVersion: "",
    epssThreshold: null,
    kind: "scan",
    baseRunId: null,
    hasSbom: false,
    scope: null,
  }) as ScanRun;

const defaultScope: ScanScope = { include: [], exclude: [], tools: ["sast", "sca", "iac", "secrets"] };

function setup(
  scanCount: number,
  role: Parameters<typeof me>[0] = "viewer",
  p: Project = project,
  scope: ScanScope = defaultScope,
  scanScope: ScanScope | null = null,
  uploadCount = 0,
) {
  const empty = { items: [], total: 0, offset: 0, limit: 100 } as never;
  vi.spyOn(api, "getProject").mockResolvedValue(p);
  const uploads = Array.from({ length: uploadCount }, (_, i) => ({
    id: i + 1,
    projectId: 1,
    originalName: `u${i + 1}.zip`,
    kind: "zip",
    fileCount: 1,
    skippedCount: 0,
    sizeBytes: 1,
    createdAt: "2026-11-13T00:00:00Z",
  }));
  vi.spyOn(api, "listUploads").mockResolvedValue({ items: uploads, total: uploads.length, offset: 0, limit: 100 } as never);
  // 新しい順（API と同じ）
  const scans = Array.from({ length: scanCount }, (_, i) => ({ ...scan(scanCount - i), scope: scanScope }));
  vi.spyOn(api, "listScans").mockResolvedValue({ items: scans, total: scans.length, offset: 0, limit: 100 } as never);
  vi.spyOn(api, "listFindings").mockResolvedValue(empty);
  vi.spyOn(api, "getScanScope").mockResolvedValue(scope);
  vi.spyOn(api, "getDiagram").mockResolvedValue(null as never);
  vi.spyOn(api, "listDocuments").mockResolvedValue(empty);
  vi.spyOn(api, "listTransmissions").mockResolvedValue(empty);
  vi.spyOn(api, "getExternalAISettings").mockRejectedValue(new Error("x"));
  vi.spyOn(api, "getDataStatus").mockRejectedValue(new Error("x"));
  render(
    <MeContext.Provider value={me(role)}>
      <ProjectDetail projectId={1} />
    </MeContext.Provider>,
  );
}

// スキャン履歴の各スキャンの番号（#12 など）を、表示されている順に返す。
const shownScanIds = () => Array.from(document.querySelectorAll(".scan-list .scan-id")).map((e) => e.textContent);

describe("ProjectDetail のスキャン履歴（Issue #115）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("新しい5件だけを出し、「さらに表示」で残りを出す", async () => {
    setup(8);
    const more = await screen.findByRole("button", { name: "さらに表示（残り 3 件）" });
    expect(shownScanIds()).toEqual(["#8", "#7", "#6", "#5", "#4"]);

    fireEvent.click(more);
    expect(shownScanIds()).toHaveLength(8);
    expect(more.getAttribute("aria-expanded")).toBe("true");

    fireEvent.click(screen.getByRole("button", { name: "表示を減らす" }));
    expect(shownScanIds()).toHaveLength(5);
  });

  it("5件以下なら「さらに表示」を出さない", async () => {
    setup(5);
    await screen.findByText("#5");
    expect(shownScanIds()).toHaveLength(5);
    expect(screen.queryByRole("button", { name: /さらに表示/ })).toBeNull();
  });
});

describe("ProjectDetail の名前の変更（Issue #204）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("メンバーは名前を変えて保存でき、見出しに反映される。目標日はそのまま送る", async () => {
    setup(0, "member", { ...project, targetDate: "2026-12-01" });
    const update = vi.spyOn(api, "updateProject").mockResolvedValue({ ...project, name: "新しい名前", targetDate: "2026-12-01" });

    fireEvent.click(await screen.findByRole("button", { name: "名前を変更" }));
    fireEvent.change(screen.getByLabelText("プロジェクト名"), { target: { value: "  新しい名前  " } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    expect(await screen.findByRole("heading", { level: 1, name: "新しい名前" })).toBeTruthy();
    expect(update).toHaveBeenCalledWith(1, "新しい名前", "2026-12-01");
  });

  it("空の名前では保存できない", async () => {
    setup(0, "member");
    fireEvent.click(await screen.findByRole("button", { name: "名前を変更" }));
    fireEvent.change(screen.getByLabelText("プロジェクト名"), { target: { value: "   " } });
    expect((screen.getByRole("button", { name: "保存" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("保存に失敗したらエラーを出し、編集を続けられる", async () => {
    setup(0, "member");
    vi.spyOn(api, "updateProject").mockRejectedValue(new ApiError(400, "invalid_input", "プロジェクト名は100文字以内にしてください"));

    fireEvent.click(await screen.findByRole("button", { name: "名前を変更" }));
    fireEvent.change(screen.getByLabelText("プロジェクト名"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    expect(await screen.findByText("プロジェクト名は100文字以内にしてください")).toBeTruthy();
    expect(screen.getByLabelText("プロジェクト名")).toBeTruthy();
  });

  it("閲覧者には「名前を変更」を出さない", async () => {
    setup(0, "viewer");
    await screen.findByRole("heading", { level: 1, name: "p" });
    expect(screen.queryByRole("button", { name: "名前を変更" })).toBeNull();
  });

  it("名前を HTML として表示しない", async () => {
    setup(0, "member", { ...project, name: "<img src=x onerror=alert(1)>" });
    await screen.findByRole("heading", { level: 1, name: "<img src=x onerror=alert(1)>" });
    expect(document.querySelector(".hero-main img")).toBeNull();
  });
});

describe("ProjectDetail の取り込み用コマンド（Issue #206）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("メンバーには、プロジェクトの ID を入れたコマンドを出す", async () => {
    setup(0, "member");
    expect(await screen.findByText("コマンドで取り込む")).toBeTruthy();
    expect(document.querySelector(".upload-commands")?.textContent).toMatch(/vulnora(\.exe)? upload -project 1 -dir /);
  });

  it("閲覧者には出さない（取り込めないため）", async () => {
    setup(0, "viewer");
    await screen.findByRole("heading", { level: 1, name: "p" });
    expect(screen.queryByText("コマンドで取り込む")).toBeNull();
  });
});

describe("ProjectDetail のスキャンの条件（Issue #248）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const narrowed: ScanScope = {
    include: ["src/**", "<img src=x onerror=alert(1)>"],
    exclude: ["**/testdata/"],
    tools: ["sast", "secrets"],
  };

  it("条件がなければ、そう伝える", async () => {
    setup(0, "member");
    expect(await screen.findByText(/条件はありません/)).toBeTruthy();
    expect(screen.queryByText(/対象のファイルかツールを絞っています/)).toBeNull();
  });

  it("閲覧者には条件を見せ、変更させない。パターンを HTML として表示しない", async () => {
    setup(0, "viewer", project, narrowed);
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeTruthy();
    expect(screen.getByText("**/testdata/")).toBeTruthy();
    expect(screen.getByText("SAST、Secrets")).toBeTruthy();
    expect(document.querySelector("#project-scope img")).toBeNull();
    expect(screen.queryByRole("button", { name: "条件を変更" })).toBeNull();
    // 絞っていることを、スキャンのボタンの近くでも知らせる
    expect(screen.getByText(/対象のファイルかツールを絞っています/)).toBeTruthy();
  });

  it("メンバーは条件を変えて保存できる。1行に1つで、空の行は落とす。Secrets は外せない。除外を置くと保存の前に確かめる", async () => {
    setup(0, "member");
    const put = vi.spyOn(api, "putScanScope").mockResolvedValue(narrowed);
    const ask = vi.spyOn(window, "confirm").mockReturnValue(true);

    fireEvent.click(await screen.findByRole("button", { name: "条件を変更" }));
    fireEvent.change(screen.getByLabelText(/対象にするパス/), { target: { value: "  src/**  \n\n<img src=x onerror=alert(1)>\r\n" } });
    fireEvent.change(screen.getByLabelText(/除くパス/), { target: { value: "**/testdata/" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "SCA" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "IaC" }));
    const secrets = screen.getByRole("checkbox", { name: /Secrets/ }) as HTMLInputElement;
    expect(secrets.checked).toBe(true);
    expect(secrets.disabled).toBe(true);
    // SCA と IaC の注意を出す
    expect(screen.getByText(/ロックファイル/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    expect(await screen.findByText("**/testdata/")).toBeTruthy();
    expect(ask).toHaveBeenCalledOnce();
    expect(ask.mock.calls[0]?.[0]).toContain("シークレットなどを見落とすおそれがあります");
    // 前後の空白は書き換えずに送る（サーバーが拒否して理由を返す）
    expect(put).toHaveBeenCalledWith(1, {
      include: ["  src/**  ", "<img src=x onerror=alert(1)>"],
      exclude: ["**/testdata/"],
      tools: ["sast", "secrets"],
    });
    expect(screen.getByText(/対象のファイルかツールを絞っています/)).toBeTruthy();
  });

  it("除外の確認でやめたら保存しない。除外を変えなければ確かめない", async () => {
    setup(0, "member", project, narrowed);
    const put = vi.spyOn(api, "putScanScope").mockResolvedValue(narrowed);
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);

    fireEvent.click(await screen.findByRole("button", { name: "条件を変更" }));
    fireEvent.change(screen.getByLabelText(/除くパス/), { target: { value: "vendor/" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(ask).toHaveBeenCalledOnce();
    expect(put).not.toHaveBeenCalled();

    // 元の除外に戻して保存すると、確かめずに保存する
    fireEvent.change(screen.getByLabelText(/除くパス/), { target: { value: "**/testdata/" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(put).toHaveBeenCalledOnce());
    expect(ask).toHaveBeenCalledOnce();
  });

  it("条件を読めなくても、画面のほかの部分は出し、条件を書き直せる", async () => {
    setup(2, "member");
    vi.mocked(api.getScanScope).mockRejectedValue(new ApiError(500, "internal", "内部エラーが発生しました"));
    cleanup();
    render(
      <MeContext.Provider value={me("member")}>
        <ProjectDetail projectId={1} />
      </MeContext.Provider>,
    );
    expect(await screen.findByText("内部エラーが発生しました")).toBeTruthy();
    expect(shownScanIds()).toEqual(["#2", "#1"]);
    expect(screen.getByRole("button", { name: "条件を変更" })).toBeTruthy();
  });

  it("形のおかしい条件が届いても、画面を落とさずに読めないと出す", async () => {
    setup(1, "viewer", { ...project }, { include: "src/" } as unknown as ScanScope, { tools: 1 } as unknown as ScanScope);
    expect(await screen.findByText(/保存してあるスキャンの条件を読めません/)).toBeTruthy();
    expect(screen.getByText("条件で絞った").getAttribute("title")).toBe("このスキャンで使った条件の記録を読めません");
  });

  it("保存を断られたら理由を出し、編集を続けられる", async () => {
    setup(0, "member");
    vi.spyOn(api, "putScanScope").mockRejectedValue(new ApiError(400, "invalid_input", "include の 1 個目: .. は使えません"));

    fireEvent.click(await screen.findByRole("button", { name: "条件を変更" }));
    fireEvent.change(screen.getByLabelText(/対象にするパス/), { target: { value: "../x" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    expect(await screen.findByText("include の 1 個目: .. は使えません")).toBeTruthy();
    expect(screen.getByLabelText(/対象にするパス/)).toBeTruthy();
  });

  it("条件で絞ったスキャンには、履歴で印を付ける", async () => {
    setup(2, "viewer", project, defaultScope, narrowed);
    const pills = await screen.findAllByText("条件で絞った");
    expect(pills).toHaveLength(2);
    expect(pills[0]?.getAttribute("title")).toContain(
      "対象 src/**、<img src=x onerror=alert(1)> ・ 除外 **/testdata/ ・ ツール SAST、Secrets",
    );
  });
});

describe("ProjectDetail の複数のアップロードの警告（Issue #247）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const warning = /アップロードが \d+ 件あり、まとめてスキャンします/;

  it("2件以上なら、スキャンの前に件数を出して警告する", async () => {
    setup(0, "member", project, defaultScope, null, 3);
    expect(await screen.findByText(/アップロードが 3 件あり、まとめてスキャンします/)).toBeTruthy();
    // 警告するだけで、スキャンは止めない。
    expect((screen.getByRole("button", { name: "スキャン" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("1件なら出さない", async () => {
    setup(0, "member", project, defaultScope, null, 1);
    await screen.findByRole("button", { name: "スキャン" });
    expect(screen.queryByText(warning)).toBeNull();
  });

  it("閲覧者には出さない（スキャンできないため）", async () => {
    setup(0, "viewer", project, defaultScope, null, 3);
    await screen.findByText("u1.zip");
    expect(screen.queryByText(warning)).toBeNull();
  });
});

describe("ProjectDetail の種別の説明のポップアップ（Issue #283）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    cleanup();
  });

  const help = (label: string) => screen.getByRole("button", { name: `${label} の説明` });
  const popover = () => screen.queryByRole("region", { name: /の説明$/ });

  it("押すと、その種別の見つけるもの、まずすること、注意を出し、もう一度押すと閉じる", async () => {
    setup(0);
    await screen.findByRole("list", { name: "使うスキャンツール" });
    expect(popover()).toBeNull();

    fireEvent.click(help("Secrets"));
    expect(help("Secrets").getAttribute("aria-expanded")).toBe("true");
    const region = screen.getByRole("region", { name: "Secrets（シークレット） の説明" });
    expect(region.textContent).toContain("無効にして発行し直す");
    expect(region.textContent).toContain("重大度によらず P0 になる");
    expect(region.querySelector('a[href="#/help"]')).toBeTruthy();

    fireEvent.click(help("Secrets"));
    expect(popover()).toBeNull();
    expect(help("Secrets").getAttribute("aria-expanded")).toBe("false");
  });

  it("開くのは1つだけ。Esc と外側のクリックで閉じる", async () => {
    setup(0);
    await screen.findByRole("list", { name: "使うスキャンツール" });

    fireEvent.click(help("SAST"));
    fireEvent.click(help("SCA"));
    expect(screen.getAllByRole("region", { name: /の説明$/ })).toHaveLength(1);
    expect(screen.getByRole("region", { name: "SCA（依存ライブラリ） の説明" })).toBeTruthy();
    expect(help("SAST").getAttribute("aria-expanded")).toBe("false");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(popover()).toBeNull();

    fireEvent.click(help("IaC"));
    fireEvent.mouseDown(screen.getByRole("region", { name: "IaC（インフラの定義） の説明" }));
    expect(popover()).toBeTruthy();
    fireEvent.mouseDown(document.body);
    expect(popover()).toBeNull();
  });

  it("見出しを付けて分けて出し、閉じるボタンで閉じる", async () => {
    setup(0);
    await screen.findByRole("list", { name: "使うスキャンツール" });

    fireEvent.click(help("SAST"));
    const terms = Array.from(document.querySelectorAll(".engine-popover dt")).map((e) => e.textContent);
    expect(terms).toEqual(["見つけるもの", "まずすること", "注意"]);

    fireEvent.click(screen.getByRole("button", { name: "説明を閉じる" }));
    expect(popover()).toBeNull();
  });
});
