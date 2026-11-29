import { useState } from "react";

// UploadCommands は、手元のリポジトリを取り込むコマンドを、プロジェクトの ID を入れて見せる（Issue #206）。
// 画面は表示とコピーだけを行い、コマンドは実行しない。トークンなどの秘密情報は入れない。
// CLI は、取り込むフォルダがある PC で動かす。Docker で起動していても、コンテナの中からは PC のフォルダが見えない。
// そのため、CLI を用意する手順から出し、OS ごとに書き方を変える（Issue #214）。

export type OS = "windows" | "mac" | "linux";

export const OS_LABEL: Record<OS, string> = { windows: "Windows（PowerShell）", mac: "macOS", linux: "Linux" };

// detectOS は、ブラウザの OS から既定の選択を決める。分からなければ Linux にする。
export function detectOS(userAgent: string): OS {
  if (/Windows/i.test(userAgent)) return "windows";
  if (/Mac OS X|Macintosh/i.test(userAgent)) return "mac";
  return "linux";
}

// 配布物（infra/Dockerfile の dist ステージ。版の既定は dev）の名前。CPU が違うときの名前は、画面の注記で出す。
const ARCHIVE: Record<OS, { name: string; other: string }> = {
  windows: { name: "vulnora_dev_windows_amd64", other: "Arm の PC は windows_arm64" },
  mac: { name: "vulnora_dev_darwin_arm64", other: "Intel の Mac は darwin_amd64" },
  linux: { name: "vulnora_dev_linux_amd64", other: "Arm の PC は linux_arm64" },
};

// 確かめる（-dry-run）と取り込むは、別々にコピーさせる。まとめて貼り付けると、確かめる前に取り込みまで走るため。
export function uploadCommands(projectId: number, os: OS = "linux") {
  // 番号以外が来ても、コマンドに余計な文字を入れない。
  const id = Number.isSafeInteger(projectId) && projectId > 0 ? String(projectId) : "<ID>";
  const win = os === "windows";
  const exe = win ? ".\\vulnora.exe" : "./vulnora";
  const dir = win ? "C:\\work\\my-repo" : "~/work/my-repo";
  const a = ARCHIVE[os].name;
  return {
    build: "docker build -f infra/Dockerfile --target dist --output type=local,dest=dist .",
    extract: win ? `Expand-Archive dist\\${a}.zip -DestinationPath .\ncd ${a}` : `tar -xzf dist/${a}.tar.gz\ncd ${a}`,
    setToken: `${exe} set-token`,
    dryRun: `${exe} upload -project ${id} -dir ${dir} -dry-run`,
    upload: `${exe} upload -project ${id} -dir ${dir}`,
    archive: "git archive --format=tar.gz -o src.tar.gz HEAD",
    dir,
  };
}

function CommandBlock({ label, text }: { label: string; text: string }) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="command-block">
      <pre>
        <code>{text}</code>
      </pre>
      <div className="row">
        <button type="button" className="ghost" onClick={() => void onCopy()} aria-label={`${label}をコピー`}>
          コピー
        </button>
        {copied && (
          <span className="muted small" role="status">
            コピーしました
          </span>
        )}
      </div>
    </div>
  );
}

export function UploadCommands({ projectId }: { projectId: number }) {
  const [os, setOS] = useState<OS>(() => detectOS(navigator.userAgent));
  const c = uploadCommands(projectId, os);
  const archive = ARCHIVE[os];

  return (
    <details className="upload-commands">
      <summary>コマンドで取り込む</summary>
      <p className="muted small">
        CLI（<code>vulnora</code>）で、取り込むフォルダがある PC から送ります。Git の作業コピーなら <code>.gitignore</code> に従い、
        <code>.git</code> は送りません。
      </p>

      <fieldset className="os-switch">
        <legend>使っている OS</legend>
        {(Object.keys(OS_LABEL) as OS[]).map((o) => (
          <label key={o} className={os === o ? "is-active" : undefined}>
            <input type="radio" name={`os-${projectId}`} value={o} checked={os === o} onChange={() => setOS(o)} />
            {OS_LABEL[o]}
          </label>
        ))}
      </fieldset>

      <ol className="cli-steps">
        <li>
          <h4>CLI を用意する（初回だけ）</h4>
          <p className="muted small">
            Docker で起動していても、CLI はこの PC に用意します（コンテナの中からは、この PC のフォルダが見えないため）。vulnora
            のリポジトリのフォルダで次を実行すると、<code>dist</code> に作られます。Docker だけで作れ、数分かかります。
          </p>
          <CommandBlock label="CLI を作るコマンド" text={c.build} />
          <p className="muted small">できたアーカイブを展開し、そのフォルダに移ります（{archive.other}）。</p>
          <CommandBlock label="展開するコマンド" text={c.extract} />
        </li>
        <li>
          <h4>トークンを保存する（初回だけ）</h4>
          <p className="muted small">
            「設定」→「API トークン」で発行したトークンを、次のコマンドのあとに貼り付けて Enter を押します。環境変数{" "}
            <code>VULNORA_API_TOKEN</code> で渡しても構いません。
          </p>
          <CommandBlock label="トークンを保存するコマンド" text={c.setToken} />
        </li>
        <li>
          <h4>送る内容を確かめる</h4>
          <p className="muted small">
            <code>{c.dir}</code> は、取り込むフォルダに置き換えます。まだ送りません。
          </p>
          <CommandBlock label="確かめるコマンド" text={c.dryRun} />
        </li>
        <li>
          <h4>取り込む</h4>
          <p className="muted small">取り込みに成功したら、古い版を置き換えます。</p>
          <CommandBlock label="取り込むコマンド" text={c.upload} />
        </li>
      </ol>

      <p className="muted small">
        CLI を使わないときは、リポジトリのフォルダでアーカイブを作り、上の欄から <code>src.tar.gz</code>{" "}
        を選びます。コミット済みのファイルだけが入ります。
      </p>
      <CommandBlock label="アーカイブを作るコマンド" text={c.archive} />
      <p className="muted small">
        詳しくは<a href="#/help">使い方</a>の「コマンドで操作する（CLI）」を見てください。
      </p>
    </details>
  );
}
