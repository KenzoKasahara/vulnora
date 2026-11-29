import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { MeContext } from "./common";
import { GUIDES, Help, matchGuide } from "./Help";
import { FLAG_ONBOARDING_DISMISSED, readFlag, tourFlag, writeFlag } from "./prefs";
import { me } from "./test-utils";

function renderHelp() {
  render(
    <MeContext.Provider value={me("member")}>
      <Help />
    </MeContext.Provider>,
  );
}

const nav = () => screen.getByRole("navigation", { name: "作業の一覧" });
const navItems = () =>
  within(nav())
    .getAllByRole("button")
    .map((b) => b.textContent);
const mainTitle = () => document.querySelector("#help-title")?.textContent;

describe("Help（Issue #209、#212）", () => {
  afterEach(() => {
    localStorage.clear();
  });

  it("左に作業の一覧とよくある質問、右に選んだ1件だけを出す", () => {
    renderHelp();
    expect(screen.getByRole("heading", { level: 1, name: "使い方" })).toBeTruthy();
    expect(navItems()).toEqual([...GUIDES.map((g) => g.title), "よくある質問"]);
    // 最初は先頭の作業。本文は1件だけ
    expect(mainTitle()).toBe(GUIDES[0]?.title);
    expect(document.querySelectorAll(".help-main").length).toBe(1);
    expect(within(nav()).getByRole("button", { name: GUIDES[0]?.title }).getAttribute("aria-current")).toBe("true");
  });

  it("一覧で選ぶと、その作業の手順と注意を出し、見出しにフォーカスを移す", () => {
    renderHelp();
    fireEvent.click(within(nav()).getByRole("button", { name: "コードを取り込む" }));
    expect(mainTitle()).toBe("コードを取り込む");
    expect(document.querySelectorAll(".help-steps > li").length).toBe(3);
    expect(screen.getByRole("region", { name: "注意" })).toBeTruthy();
    expect(document.activeElement?.id).toBe("help-title");
  });

  it("前後の作業へ移れる", () => {
    renderHelp();
    fireEvent.click(screen.getByRole("button", { name: `${GUIDES[1]?.title} →` }));
    expect(mainTitle()).toBe(GUIDES[1]?.title);
    fireEvent.click(screen.getByRole("button", { name: `← ${GUIDES[0]?.title}` }));
    expect(mainTitle()).toBe(GUIDES[0]?.title);
  });

  it("はじめての流れの段から、その作業を開く", () => {
    renderHelp();
    const flow = screen.getByRole("navigation", { name: "はじめての流れ" });
    fireEvent.click(within(flow).getByRole("button", { name: /出力する/ }));
    expect(mainTitle()).toBe("レポートと SBOM を出す");
  });

  it("CLI のガイドに、Windows の書き方を正しく出す（Issue #214）", () => {
    renderHelp();
    fireEvent.click(within(nav()).getByRole("button", { name: "コマンドで操作する（CLI）" }));
    const text = document.querySelector(".help-main")?.textContent ?? "";
    expect(text).toContain(".\\vulnora.exe projects");
    expect(text).toContain("--target dist");
  });

  it("文書のガイドに、AI に渡る条件と確かめ方を出し、「文書」で探せる（Issue #223）", () => {
    renderHelp();
    const input = screen.getByLabelText("やりたいことで探す");
    fireEvent.change(input, { target: { value: "文書" } });
    expect(navItems()).toContain("文書を AI 解析に使う");

    fireEvent.click(within(nav()).getByRole("button", { name: "文書を AI 解析に使う" }));
    const text = (document.querySelector(".help-main")?.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain("「AI 解析に使う」を付けます");
    expect(text).toContain("「AI で解析」");
    expect(text).toContain("「参考にした文書」");
    expect(text).toContain("スキャンの対象にはなりません");
    expect(text).toContain("外部の AI への送信は既定で無効です");
  });

  it("調べる範囲と調べないものを出し、「DAST」や「ライセンス」で探せる（Issue #277）", () => {
    renderHelp();
    const input = screen.getByLabelText("やりたいことで探す");
    for (const q of ["DAST", "ライセンス", "0件"]) {
      fireEvent.change(input, { target: { value: q } });
      expect(navItems()).toContain("調べる範囲と、調べないもの");
    }
    fireEvent.click(within(nav()).getByRole("button", { name: "調べる範囲と、調べないもの" }));
    const text = (document.querySelector(".help-main")?.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain("取り込んだリポジトリの中身だけを調べます");
    expect(text).toContain("動かしての検査（DAST、ペネトレーションテスト、ポートスキャン）はしません");
    expect(text).toContain("コンテナイメージの OS パッケージの脆弱性は見ません");
    expect(text).toContain("検出が0件でも、安全とは限りません");
  });

  it("検出の種別のガイドに、種別ごとの検出対象とまずすることを出し、ツールの名前で探せる（Issue #280）", () => {
    renderHelp();
    const input = screen.getByLabelText("やりたいことで探す");
    for (const q of ["Gitleaks", "Trivy", "ロックファイル"]) {
      fireEvent.change(input, { target: { value: q } });
      expect(navItems()).toContain("検出の種別（SAST・SCA・IaC・Secrets）");
    }
    fireEvent.click(within(nav()).getByRole("button", { name: "検出の種別（SAST・SCA・IaC・Secrets）" }));
    expect(document.querySelectorAll(".help-steps > li").length).toBe(4);
    const text = (document.querySelector(".help-main")?.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain("同梱の最小ルールだけを使い");
    expect(text).toContain("まずすること: まず、その鍵やトークンを無効にして発行し直す");
    expect(text).toContain("Helm と Kustomize は対象外");
  });

  it("よくある質問で、検出が0件でも安全とは限らないことを伝える（Issue #277）", () => {
    renderHelp();
    fireEvent.click(within(nav()).getByRole("button", { name: "よくある質問" }));
    fireEvent.click(screen.getByText("検出が0件なら安全ですか"));
    expect(document.querySelector(".help-faq")?.textContent).toContain("安全とは限りません");
  });

  it("どのガイドの文にも、制御文字が混ざっていない", () => {
    renderHelp();
    for (const g of GUIDES) {
      fireEvent.click(within(nav()).getByRole("button", { name: g.title }));
      // biome-ignore lint/suspicious/noControlCharactersInRegex: 制御文字が無いことを確かめる
      expect(document.querySelector(".help-main")?.textContent ?? "").not.toMatch(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/);
    }
  });

  it("よくある質問を開ける", () => {
    renderHelp();
    fireEvent.click(within(nav()).getByRole("button", { name: "よくある質問" }));
    expect(mainTitle()).toBe("よくある質問");
    expect(screen.getByText("同じ検出が2重に出ます")).toBeTruthy();
  });

  it("検索で一覧を絞り込み、選んでいた作業が消えたら残った最初の作業を出す", () => {
    renderHelp();
    const input = screen.getByLabelText("やりたいことで探す");
    fireEvent.change(input, { target: { value: "パスワード" } });
    expect(navItems()).toContain("アカウントを守る");
    expect(navItems()).not.toContain("スキャンする");
    expect(navItems()).toContain(mainTitle());

    fireEvent.change(input, { target: { value: "存在しない言葉" } });
    expect(screen.getByText("見つかりませんでした。")).toBeTruthy();
    expect(mainTitle()).toBe("よくある質問");
  });

  it("「もう一度見る」で、ツアーとチェックリストの記録を消す", () => {
    writeFlag(1, tourFlag("projects"), true);
    writeFlag(1, tourFlag("findings"), true);
    writeFlag(1, FLAG_ONBOARDING_DISMISSED, true);
    renderHelp();
    fireEvent.click(screen.getByRole("button", { name: "ツアーとチェックリストをもう一度見る" }));
    expect(readFlag(1, tourFlag("projects"))).toBe(false);
    expect(readFlag(1, tourFlag("findings"))).toBe(false);
    expect(readFlag(1, FLAG_ONBOARDING_DISMISSED)).toBe(false);
    expect(screen.getByRole("status").textContent).toContain("もう一度表示されます");
  });

  it("リンクは画面の中（#/）だけにする", () => {
    renderHelp();
    for (const a of document.querySelectorAll(".help a")) {
      expect(a.getAttribute("href")).toMatch(/^#\//);
    }
  });
});

describe("matchGuide", () => {
  const g = GUIDES.find((x) => x.id === "report");
  it.each([
    ["", true],
    ["レポート", true],
    ["pdf", true], // 大文字小文字を区別しない
    ["レポート marp", true], // すべての言葉を含む
    ["レポート パスワード", false],
  ])("%s → %s", (q, want) => {
    expect(g && matchGuide(g, q)).toBe(want);
  });
});
