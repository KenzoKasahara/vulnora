import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { UploadCommands, detectOS, uploadCommands } from "./UploadCommands";

describe("uploadCommands（Issue #206、#214）", () => {
  it("プロジェクトの ID を入れ、OS ごとに書き方を変える", () => {
    const win = uploadCommands(12, "windows");
    expect(win.dryRun).toBe(".\\vulnora.exe upload -project 12 -dir C:\\work\\my-repo -dry-run");
    expect(win.upload).toBe(".\\vulnora.exe upload -project 12 -dir C:\\work\\my-repo");
    expect(win.setToken).toBe(".\\vulnora.exe set-token");
    expect(win.extract).toBe("Expand-Archive dist\\vulnora_dev_windows_amd64.zip -DestinationPath .\ncd vulnora_dev_windows_amd64");

    const mac = uploadCommands(12, "mac");
    expect(mac.upload).toBe("./vulnora upload -project 12 -dir ~/work/my-repo");
    expect(mac.extract).toBe("tar -xzf dist/vulnora_dev_darwin_arm64.tar.gz\ncd vulnora_dev_darwin_arm64");
    expect(uploadCommands(12, "linux").extract).toContain("vulnora_dev_linux_amd64.tar.gz");

    expect(win.build).toBe("docker build -f infra/Dockerfile --target dist --output type=local,dest=dist .");
    expect(win.archive).toBe("git archive --format=tar.gz -o src.tar.gz HEAD");
  });

  it.each([0, -1, 1.5, Number.NaN])("正の整数でなければ ID を入れない（%s）", (id) => {
    expect(uploadCommands(id, "linux").upload).toBe("./vulnora upload -project <ID> -dir ~/work/my-repo");
  });

  it.each([
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "windows"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)", "mac"],
    ["Mozilla/5.0 (X11; Linux x86_64)", "linux"],
    ["", "linux"],
  ])("detectOS(%s) → %s", (ua, want) => {
    expect(detectOS(ua)).toBe(want);
  });
});

describe("UploadCommands", () => {
  it("OS を選ぶとコマンドが変わり、1つずつコピーできる（確かめると取り込むを一緒にコピーしない）", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, userAgent: "Mozilla/5.0 (Windows NT 10.0)", clipboard: { writeText } });
    render(<UploadCommands projectId={3} />);

    // 既定はブラウザの OS（Windows）
    expect((screen.getByLabelText("Windows（PowerShell）") as HTMLInputElement).checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "確かめるコマンドをコピー" }));
    expect(await screen.findByText("コピーしました")).toBeTruthy();
    expect(writeText).toHaveBeenLastCalledWith(".\\vulnora.exe upload -project 3 -dir C:\\work\\my-repo -dry-run");

    fireEvent.click(screen.getByLabelText("macOS"));
    fireEvent.click(screen.getByRole("button", { name: "取り込むコマンドをコピー" }));
    expect(writeText).toHaveBeenLastCalledWith("./vulnora upload -project 3 -dir ~/work/my-repo");

    fireEvent.click(screen.getByRole("button", { name: "CLI を作るコマンドをコピー" }));
    expect(writeText).toHaveBeenLastCalledWith("docker build -f infra/Dockerfile --target dist --output type=local,dest=dist .");
    fireEvent.click(screen.getByRole("button", { name: "トークンを保存するコマンドをコピー" }));
    expect(writeText).toHaveBeenLastCalledWith("./vulnora set-token");
    fireEvent.click(screen.getByRole("button", { name: "アーカイブを作るコマンドをコピー" }));
    expect(writeText).toHaveBeenLastCalledWith("git archive --format=tar.gz -o src.tar.gz HEAD");
  });

  it("Docker で起動していても、この PC に CLI を用意するよう案内する", () => {
    render(<UploadCommands projectId={3} />);
    expect(screen.getByText("CLI を用意する（初回だけ）")).toBeTruthy();
    expect(document.querySelector(".upload-commands")?.textContent).toContain("Docker で起動していても、CLI はこの PC に用意します");
  });
});
