import { useState, type FormEvent } from "react";
import { api, type Category, type ScanScope } from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";
import { categoryLabel } from "./format";
import { IconScan } from "./icons";

// スキャンの対象を絞る条件（Issue #248。要件定義書 15章「スキャン対象の絞り込みで決めたこと」）。
// 検証（書き方、個数、長さ、Secrets を外せないこと）はバックエンドが行い、画面は案内と入力のために使うだけ。

// ALL_TOOLS はツールの種別を、表示と保存の順に並べたもの（バックエンドの scanscope.AllTools と同じ）。
const ALL_TOOLS: Category[] = ["sast", "sca", "iac", "secrets"];

const DEFAULT_SCOPE: ScanScope = { include: [], exclude: [], tools: ALL_TOOLS };

/** isDefaultScope は、条件で何も絞っていないかを返す。 */
export function isDefaultScope(s: ScanScope): boolean {
  return s.include.length === 0 && s.exclude.length === 0 && ALL_TOOLS.every((t) => s.tools.includes(t));
}

// SHOWN は1行の要約に並べるパターンの数。残りは個数だけを出す。
const SHOWN = 3;

function patternText(ps: string[], none: string): string {
  if (ps.length === 0) return none;
  const head = ps.slice(0, SHOWN).join("、");
  return ps.length > SHOWN ? `${head}（ほか ${ps.length - SHOWN} 個）` : head;
}

/** scopeLine は、条件を1行の文にする（スキャン履歴と検出結果の画面で使う）。 */
export function scopeLine(s: ScanScope): string {
  const tools = ALL_TOOLS.filter((t) => s.tools.includes(t)).map((t) => categoryLabel[t]);
  return `対象 ${patternText(s.include, "すべて")} ・ 除外 ${patternText(s.exclude, "なし")} ・ ツール ${tools.join("、")}`;
}

// lines は、テキストエリアの1行を1つのパターンにする。空の行（空白だけの行も）は落とす。
// 前後の空白は落とさない（書き換えずにサーバーへ送り、拒否の理由を見せる。要件定義書 15章）。
function lines(text: string): string[] {
  return text.split(/\r?\n/).filter((l) => l.trim() !== "");
}

/**
 * readScope は、API から届いた条件の形を確かめる。形がおかしければ null を返す（画面を落とさず「読めない」と出す）。
 * 検証の正はバックエンドで、ここでは表示に使えるかだけを見る。
 */
export function readScope(v: unknown): ScanScope | null {
  if (typeof v !== "object" || v === null) return null;
  const o = v as Record<string, unknown>;
  const strs = (x: unknown): x is string[] => Array.isArray(x) && x.every((s) => typeof s === "string");
  if (!strs(o.include) || !strs(o.exclude) || !strs(o.tools)) return null;
  return { include: o.include, exclude: o.exclude, tools: o.tools.filter((t): t is Category => (ALL_TOOLS as string[]).includes(t)) };
}

/** ScopeFacts は、条件をすべて並べる（省かない。スキャンで使った条件は全部見られるようにする）。 */
export function ScopeFacts({ scope }: { scope: ScanScope }) {
  return (
    <dl className="facts scope-facts">
      <div>
        <dt>対象にするパス</dt>
        <dd>
          <PatternList patterns={scope.include} none="すべて" />
        </dd>
      </div>
      <div>
        <dt>除くパス</dt>
        <dd>
          <PatternList patterns={scope.exclude} none="なし" />
        </dd>
      </div>
      <div>
        <dt>動かすツール</dt>
        <dd>
          {ALL_TOOLS.filter((t) => scope.tools.includes(t))
            .map((t) => categoryLabel[t])
            .join("、")}
        </dd>
      </div>
    </dl>
  );
}

// PatternList は、パターンを文字どおりに並べる。
function PatternList({ patterns, none }: { patterns: string[]; none: string }) {
  if (patterns.length === 0) return <span className="muted">{none}</span>;
  return (
    <span className="scope-patterns">
      {patterns.map((p) => (
        <code key={p} className="tag">
          {p}
        </code>
      ))}
    </span>
  );
}

/** ScopeSection は、プロジェクトのスキャンの条件を表示し、メンバー以上には変更できるようにする。 */
// scope が null なのは、条件を読み込めなかったとき（loadError に理由）。そのときも、既定から書き直して保存できるようにする。
export function ScopeSection({
  projectId,
  scope: loaded,
  loadError,
  onSaved,
}: {
  projectId: number;
  scope: ScanScope | null;
  loadError: string | null;
  onSaved: (s: ScanScope) => void;
}) {
  const scope = loaded ?? DEFAULT_SCOPE;
  const { canEdit } = useRole();
  const [editing, setEditing] = useState(false);
  const [include, setInclude] = useState("");
  const [exclude, setExclude] = useState("");
  const [tools, setTools] = useState<Category[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function startEdit() {
    setInclude(scope.include.join("\n"));
    setExclude(scope.exclude.join("\n"));
    setTools(scope.tools);
    setError(null);
    setEditing(true);
  }

  function toggle(t: Category, on: boolean) {
    setTools((cur) => (on ? ALL_TOOLS.filter((x) => x === t || cur.includes(x)) : cur.filter((x) => x !== t)));
  }

  async function onSave(e: FormEvent) {
    e.preventDefault();
    const exc = lines(exclude);
    // 除外は Secrets にも効くので、見落としが起きうることを保存の前に確かめる（#248 の設計）。
    const excChanged = exc.length !== scope.exclude.length || exc.some((p, i) => p !== scope.exclude[i]);
    if (
      exc.length > 0 &&
      excChanged &&
      !confirm(
        `除くパスを ${exc.length} 個置きます。\n除いたファイルは、Secrets（シークレットの検出）を含むすべてのツールで調べなくなり、シークレットなどを見落とすおそれがあります。保存しますか？`,
      )
    ) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      // Secrets は外せない（バックエンドも拒否する）。
      const sel = ALL_TOOLS.filter((t) => t === "secrets" || tools.includes(t));
      onSaved(await api.putScanScope(projectId, { include: lines(include), exclude: exc, tools: sel }));
      setEditing(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h2>
        <IconScan />
        スキャンの条件
      </h2>
      {editing ? (
        <form className="scope-form" onSubmit={onSave}>
          <label>
            対象にするパス（1行に1つ。空ならすべて）
            <textarea
              rows={4}
              value={include}
              onChange={(e) => setInclude(e.target.value)}
              spellCheck={false}
              placeholder={"例: src/\ninfra/**/*.tf"}
            />
          </label>
          <label>
            除くパス（1行に1つ。対象より優先）
            <textarea
              rows={4}
              value={exclude}
              onChange={(e) => setExclude(e.target.value)}
              spellCheck={false}
              placeholder={"例: **/testdata/\nvendor/"}
            />
          </label>
          <fieldset className="scope-tools">
            <legend>動かすツール</legend>
            {ALL_TOOLS.map((t) => (
              <label key={t} className="check">
                <input
                  type="checkbox"
                  checked={t === "secrets" || tools.includes(t)}
                  disabled={t === "secrets"}
                  onChange={(e) => toggle(t, e.target.checked)}
                />
                {categoryLabel[t]}
                {t === "secrets" && (
                  <span className="muted small">（外せません。AI に渡すコードのシークレットを伏せるのにも使うため）</span>
                )}
              </label>
            ))}
          </fieldset>
          <ScopeGuide />
          <div className="row">
            <button type="submit" disabled={busy}>
              {busy ? "保存中…" : "保存"}
            </button>
            <button type="button" className="link" onClick={() => setEditing(false)} disabled={busy}>
              やめる
            </button>
          </div>
          <ErrorBox error={error} />
        </form>
      ) : (
        <>
          {loaded === null ? (
            <ErrorBox error={loadError} />
          ) : isDefaultScope(scope) ? (
            <p className="muted">条件はありません。すべてのアップロードの、すべてのファイルを、4つのツールで調べます。</p>
          ) : (
            <ScopeFacts scope={scope} />
          )}
          {canEdit && (
            <div className="row">
              <button type="button" onClick={startEdit}>
                条件を変更
              </button>
              <span className="muted small">次のスキャンから使います。実行中のスキャンには影響しません。</span>
            </div>
          )}
        </>
      )}
    </>
  );
}

// ScopeGuide は、パターンの書き方と、絞るときの注意を出す。
function ScopeGuide() {
  return (
    <div className="scope-guide">
      <ul className="desc-list muted small">
        <li>
          各アップロードの展開先（<code>u1/</code> など）の中の、ルートからのパスで書きます。<code>*</code> は <code>/</code>{" "}
          をまたがない任意の文字列、<code>**</code> は任意の深さ、<code>?</code> は <code>/</code> 以外の1文字、末尾の <code>/</code>{" "}
          はそのディレクトリの下のすべてです。どの階層にも当てるときは <code>**/testdata/</code> のように書きます。
        </li>
        <li>
          <code>!</code>、<code>[]</code>、<code>{"{}"}</code>、<code>\</code>、<code>..</code>、<code>/</code>{" "}
          で始まるパスと、見えない文字や文字の向きを変える文字は使えません。対象と除外は、それぞれ 50 個、1つ 200 バイトまでです。
        </li>
        <li>大文字と小文字は区別します。合うファイルが1つもないと、スキャンは失敗します。</li>
      </ul>
      <p className="warn-box small">
        SCA（依存ライブラリ）と IaC は、まわりのファイルも読みます。パスで絞ると、ロックファイル（<code>package-lock.json</code>{" "}
        など）や、Terraform が参照する <code>../modules</code> が対象から外れ、結果が変わることがあります。それらも対象に入れてください。
        ツールを外すと、そのツールの検出は出なくなります。前回のスキャンとの比較では、条件の外になった検出を「解消」にせず「対象外」として数えます。
      </p>
    </div>
  );
}
