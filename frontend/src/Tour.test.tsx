import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Me } from "./api";
import { MeContext } from "./common";
import { readFlag, tourFlag, writeFlag } from "./prefs";
import { me } from "./test-utils";
import { TourButton, type TourStep, useTour } from "./Tour";

const STEPS: TourStep[] = [
  { target: "a", title: "一つ目", body: "A の説明" },
  { target: "missing", title: "無い部品", body: "出ない" },
  { target: "b", title: "二つ目", body: "B の説明" },
];

function Page({ ready = true }: { ready?: boolean }) {
  const tour = useTour("projects", STEPS, "テストのツアー", ready);
  return (
    <div>
      <div data-tour="a">A</div>
      <div data-tour="b">B</div>
      <TourButton onClick={tour.start} />
      {tour.node}
    </div>
  );
}

function renderPage(user: Me = me("member"), ready = true) {
  return render(
    <MeContext.Provider value={user}>
      <Page ready={ready} />
    </MeContext.Provider>,
  );
}

describe("Tour（Issue #209）", () => {
  afterEach(() => {
    localStorage.clear();
  });

  it("初めてなら自動で出し、画面に無い部品は飛ばす。最後まで進めると記録して閉じる", () => {
    renderPage();
    const dialog = screen.getByRole("dialog", { name: "テストのツアー" });
    expect(dialog.textContent).toContain("1 / 2");
    expect(screen.getByRole("heading", { name: "一つ目" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.getByRole("heading", { name: "二つ目" })).toBeTruthy();
    expect(screen.queryByText("無い部品")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    expect(screen.getByRole("heading", { name: "一つ目" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    fireEvent.click(screen.getByRole("button", { name: "終わる" }));

    expect(screen.queryByRole("dialog")).toBeNull();
    expect(readFlag(1, tourFlag("projects"))).toBe(true);
  });

  it("見たことがあれば出さず、「この画面のツアー」で出す", () => {
    writeFlag(1, tourFlag("projects"), true);
    renderPage();
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "この画面のツアー" }));
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("Esc で閉じ、途中で閉じても記録する", () => {
    renderPage();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(readFlag(1, tourFlag("projects"))).toBe(true);
  });

  it("部品が出そろうまで（ready が false）は出さない", () => {
    renderPage(me("member"), false);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("記録は利用者ごとに分ける", () => {
    writeFlag(2, tourFlag("projects"), true);
    renderPage({ ...me("member"), id: 1 });
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("ブラウザに記録を置けなくても、画面は動く", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    renderPage();
    fireEvent.click(screen.getByRole("button", { name: "ツアーを閉じる" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
