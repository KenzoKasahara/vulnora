import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiError, api } from "./api";
import { LoginForm } from "./Auth";
import { me } from "./test-utils";

function fill(label: RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function submit() {
  fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
}

describe("LoginForm", () => {
  it("ログインできたら、利用者を渡す", async () => {
    const login = vi.spyOn(api, "login").mockResolvedValue(me("member"));
    const onLogin = vi.fn();
    render(<LoginForm onLogin={onLogin} />);
    fill(/メールアドレス/, "a@example.com");
    fill(/パスワード/, "kettle-River-91-plum");
    submit();
    await waitFor(() => expect(onLogin).toHaveBeenCalledWith(me("member")));
    expect(login).toHaveBeenCalledWith("a@example.com", "kettle-River-91-plum", "");
  });

  it("多要素認証を求められたら、コードの入力欄を出し、エラーにはしない", async () => {
    const login = vi
      .spyOn(api, "login")
      .mockRejectedValueOnce(new ApiError(401, "totp_required", "コードを入力してください"))
      .mockResolvedValueOnce(me("admin"));
    const onLogin = vi.fn();
    render(<LoginForm onLogin={onLogin} />);
    fill(/メールアドレス/, "a@example.com");
    fill(/パスワード/, "kettle-River-91-plum");
    submit();
    const code = await screen.findByLabelText(/認証アプリの6桁のコード/);
    expect(screen.queryByRole("alert")).toBeNull();

    fireEvent.change(code, { target: { value: " 123456 " } });
    submit();
    await waitFor(() => expect(onLogin).toHaveBeenCalled());
    // コードの前後の空白は除いて送る。
    expect(login).toHaveBeenLastCalledWith("a@example.com", "kettle-River-91-plum", "123456");
  });

  it("ログインに失敗したら、サーバーの文言を出し、パスワードを消す", async () => {
    vi.spyOn(api, "login").mockRejectedValue(new ApiError(401, "login_failed", "メールアドレスかパスワードが違います"));
    const onLogin = vi.fn();
    render(<LoginForm onLogin={onLogin} />);
    fill(/メールアドレス/, "a@example.com");
    fill(/パスワード/, "wrong-password-0000");
    submit();
    expect((await screen.findByRole("alert")).textContent).toBe("メールアドレスかパスワードが違います");
    expect((screen.getByLabelText(/パスワード/) as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText(/メールアドレス/) as HTMLInputElement).value).toBe("a@example.com");
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("コードが違えば、コードだけを消して、もう一度入れてもらう", async () => {
    vi.spyOn(api, "login")
      .mockRejectedValueOnce(new ApiError(401, "totp_required", "コードを入力してください"))
      .mockRejectedValueOnce(new ApiError(401, "totp_failed", "コードが違います"));
    render(<LoginForm onLogin={vi.fn()} />);
    fill(/メールアドレス/, "a@example.com");
    fill(/パスワード/, "kettle-River-91-plum");
    submit();
    fireEvent.change(await screen.findByLabelText(/認証アプリの6桁のコード/), { target: { value: "000000" } });
    submit();
    expect((await screen.findByRole("alert")).textContent).toBe("コードが違います");
    expect((screen.getByLabelText(/認証アプリの6桁のコード/) as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText(/パスワード/) as HTMLInputElement).value).toBe("kettle-River-91-plum");
  });
});
