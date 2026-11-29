import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { errorMessage, MeContext, useRole } from "./common";
import { me } from "./test-utils";

function Probe() {
  const { canEdit, isAdmin } = useRole();
  return <p>{`canEdit=${canEdit} isAdmin=${isAdmin}`}</p>;
}

describe("useRole", () => {
  it.each([
    ["admin", "canEdit=true isAdmin=true"],
    ["member", "canEdit=true isAdmin=false"],
    ["viewer", "canEdit=false isAdmin=false"],
  ] as const)("%s は %s", (role, want) => {
    render(
      <MeContext.Provider value={me(role)}>
        <Probe />
      </MeContext.Provider>,
    );
    expect(screen.getByText(want)).toBeTruthy();
  });

  it("ログインしていなければ、何もできない", () => {
    render(<Probe />);
    expect(screen.getByText("canEdit=false isAdmin=false")).toBeTruthy();
  });
});

describe("errorMessage", () => {
  it.each([
    [new ApiError(401, "unauthorized", "x"), "ログインしていません。"],
    [new ApiError(401, "login_failed", "メールアドレスかパスワードが違います"), "メールアドレスかパスワードが違います"],
    [new ApiError(400, "invalid_input", "名前が長すぎます"), "名前が長すぎます"],
    [new Error("内部の詳細"), "予期しないエラーが発生しました"],
    ["文字列", "予期しないエラーが発生しました"],
  ])("%s", (e, want) => {
    expect(errorMessage(e)).toBe(want);
  });
});
