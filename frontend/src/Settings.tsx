import { type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { PROMPT_FINDING_ANALYSIS, api, type AISettings, type PrioritySettings, type Prompt } from "./api";
import { ErrorBox, Loading, errorMessage, useRole } from "./common";
import { formatDate, formatPercent } from "./format";
import { AccountSection } from "./Account";
import { AuditLogSection } from "./AuditLog";
import { DataStatusSection } from "./DataStatus";
import { ExternalAISection } from "./AIPolicy";
import { Markdown } from "./Markdown";
import { jumpTo } from "./Toc";
import { UsersSection } from "./Users";

// 設定の項目。adminOnly は管理者にだけ出す項目。subs は、その項目の中の見出し（h2 の文字）。
type Pane = { id: string; label: string; adminOnly: boolean; subs?: string[] };

const panes: Pane[] = [
  {
    id: "settings-account",
    label: "アカウント",
    adminOnly: false,
    subs: ["ログイン情報", "パスワード", "多要素認証（認証アプリ）", "API トークン"],
  },
  { id: "settings-data", label: "スキャンのデータ", adminOnly: false },
  { id: "settings-users", label: "利用者", adminOnly: true },
  { id: "settings-priority", label: "優先度の加点", adminOnly: true },
  { id: "settings-ai", label: "AI（ローカル LLM）", adminOnly: true },
  { id: "settings-external-ai", label: "AI（外部への送信）", adminOnly: true },
  { id: "settings-prompt", label: "プロンプト", adminOnly: true },
  { id: "settings-audit", label: "監査ログ", adminOnly: true },
];

// Settings は設定の画面。左で選んだ項目だけを右に出す（Issue #230）。
// 出していない項目は hidden で隠すだけにし、切り替えても入力途中の内容を消さない。
// onAccountChanged は、自分のアカウントの状態（多要素認証の有効・無効）が変わったときに呼ぶ。
export function Settings({ onAccountChanged }: { onAccountChanged: () => void }) {
  const { isAdmin } = useRole();
  const entries = useMemo(() => panes.filter((e) => isAdmin || !e.adminOnly), [isAdmin]);
  const [chosen, setSelected] = useState("settings-account");
  // 選んでいた項目が出せなくなったら（ロールが管理者でなくなったときなど）、「アカウント」に戻す。
  const selected = entries.some((e) => e.id === chosen) ? chosen : "settings-account";
  // 選んだあとに移る見出し。null なら項目の先頭へ。選んだ項目が表示されてから移る。
  const [jump, setJump] = useState<{ id: string; heading?: string } | null>(null);

  useEffect(() => {
    if (!jump) return;
    const box = document.getElementById(jump.id);
    if (!box) return;
    if (jump.heading) {
      jumpTo(jump.id, jump.heading);
    } else {
      // 項目の先頭が画面の上に隠れているときだけ戻す。見出しにはフォーカスを移す（キーボードと読み上げのため）。
      const h2 = box.querySelector("h2");
      if (box.getBoundingClientRect().top < 0) jumpTo(jump.id);
      else if (h2) {
        h2.setAttribute("tabindex", "-1");
        h2.focus({ preventScroll: true });
      }
    }
    setJump(null);
  }, [jump]);

  function select(id: string, heading?: string) {
    setSelected(id);
    setJump({ id, heading });
  }

  const pane = (id: string, children: ReactNode) => (
    <div id={id} className="toc-anchor settings-pane" hidden={selected !== id}>
      {children}
    </div>
  );

  return (
    <section>
      <p className="breadcrumb">
        <a href="#/">プロジェクト</a> / 設定
      </p>
      <header className="page-head">
        <div>
          <p className="eyebrow">Settings</p>
          <h1>設定</h1>
          <p className="lead">アカウント、利用者、優先度の加点、AI を設定します。管理者は監査ログも見られます。</p>
        </div>
      </header>
      <div className="toc-layout">
        <nav className="toc" aria-label="設定の項目">
          <p className="toc-title">項目</p>
          <ol>
            {entries.map((e) => (
              <li key={e.id}>
                <button
                  type="button"
                  className={selected === e.id ? "toc-link is-active" : "toc-link"}
                  aria-current={selected === e.id ? "page" : undefined}
                  aria-controls={e.id}
                  onClick={() => select(e.id)}
                >
                  {e.label}
                </button>
                {e.subs && (
                  <ol className="toc-subs">
                    {e.subs.map((s) => (
                      <li key={s}>
                        <button type="button" className="toc-link toc-sub" onClick={() => select(e.id, s)}>
                          {s}
                        </button>
                      </li>
                    ))}
                  </ol>
                )}
              </li>
            ))}
          </ol>
          {!isAdmin && (
            <p className="muted small settings-nav-note">
              利用者の管理と、優先度の加点、AI（外部への送信を含む）、プロンプトの設定は、管理者だけが変更できます。監査ログは管理者だけが見られます。
            </p>
          )}
        </nav>
        <div className="toc-body">
          {pane("settings-account", <AccountSection onChanged={onAccountChanged} />)}
          {pane("settings-data", <DataStatusSection />)}
          {isAdmin && (
            <>
              {pane("settings-users", <UsersSection />)}
              {pane("settings-priority", <PriorityBoost />)}
              {pane("settings-ai", <AIConnection />)}
              {pane("settings-external-ai", <ExternalAISection />)}
              {pane("settings-prompt", <PromptEditor />)}
              {pane("settings-audit", <AuditLogSection />)}
            </>
          )}
        </div>
      </div>
    </section>
  );
}

// PriorityBoost は EPSS・KEV による優先度の加点の設定（Issue #52）。閾値は次のスキャンから使い、過去のスキャン結果は変えない。
function PriorityBoost() {
  const [settings, setSettings] = useState<PrioritySettings | null>(null);
  const [threshold, setThreshold] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .getPrioritySettings()
      .then((s) => {
        setSettings(s);
        setThreshold(String(s.epssThreshold));
      })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  async function onSave(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(false);
    const v = Number(threshold);
    if (threshold.trim() === "" || !Number.isFinite(v) || v <= 0 || v > 1) {
      setError("閾値は 0 より大きく 1 以下の数値にしてください");
      return;
    }
    setBusy(true);
    try {
      const s = await api.putPrioritySettings(v);
      setSettings(s);
      setThreshold(String(s.epssThreshold));
      setSaved(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (!settings) {
    return (
      <section className="panel">
        <h2>優先度の加点（EPSS・KEV）</h2>
        <ErrorBox error={error} />
        {!error && <Loading />}
      </section>
    );
  }

  const { intel } = settings;
  return (
    <section className="panel">
      <h2>優先度の加点（EPSS・KEV）</h2>
      <p className="muted small">CVE のある検出（依存ライブラリの脆弱性）の優先度を、実際の悪用の状況で上げます。</p>
      <ul className="desc-list muted small" aria-label="加点の規則">
        <li>KEV（CISA が公開する、悪用が確認された脆弱性の一覧）に載っていれば、重大度によらず P0 にします。</li>
        <li>EPSS（30日以内に悪用される確率の予測、0〜1）が閾値以上なら、1段階上げます（P0 が上限）。</li>
        <li>
          データは <code>update-db</code> を実行したときにだけ取得します。スキャン中は通信せず、検出結果や CVE 番号は外部に送りません。
        </li>
      </ul>
      <p className="muted small">
        出典: EPSS は FIRST の Exploit Prediction Scoring System（www.first.org/epss）、KEV は CISA の Known Exploited Vulnerabilities
        Catalog
      </p>
      <dl className="intel-status">
        <dt>KEV</dt>
        <dd>{intel.kevVersion ? `版 ${intel.kevVersion}（${formatDate(intel.kevFetchedAt)} に取得）` : "未取得"}</dd>
        <dt>EPSS</dt>
        <dd>{intel.epssDate ? `${intel.epssDate} 時点（${formatDate(intel.epssFetchedAt)} に取得）` : "未取得"}</dd>
      </dl>
      {(!intel.kevVersion || !intel.epssDate) && (
        <p className="warn small" role="status">
          未取得のデータがあります。<code>update-db</code>{" "}
          を実行すると、次のスキャンから加点します。取得するまでは、その分の加点をしません。
        </p>
      )}
      <form className="settings-form" onSubmit={onSave}>
        <label>
          EPSS の閾値（0 より大きく 1 以下。既定は {settings.defaultEpssThreshold}）
          <input value={threshold} onChange={(e) => setThreshold(e.target.value)} inputMode="decimal" size={8} required />
        </label>
        <div className="desc-guide" role="note" aria-label="閾値の目安">
          <p className="small">
            <strong>閾値の目安</strong>（迷ったら既定の {settings.defaultEpssThreshold} のままで構いません）
          </p>
          <ul className="desc-list small">
            <li>
              {settings.defaultEpssThreshold}（既定）: 30日以内に悪用される確率が {formatPercent(settings.defaultEpssThreshold)}{" "}
              以上のものを1段階上げます。
            </li>
            <li>下げる（例: 0.05）: 上がる検出が増えます。見逃しを減らしたいときや、対応の手が足りているときに。</li>
            <li>上げる（例: 0.3〜0.5）: 上がる検出が減り、悪用の見込みが高いものに絞れます。上位の優先度が多すぎて手が回らないときに。</li>
            <li>KEV に載っている脆弱性は、閾値によらず P0 になります。</li>
            <li>
              各検出の EPSS の値は、検出結果の詳細の「EPSS」で確かめられます。閾値以上で上がったものには、一覧に「EPSS
              35.0%」のような印が付きます。
            </li>
          </ul>
          <p className="muted small">変更は次のスキャンから使います。過去のスキャン結果の優先度は変わりません。</p>
        </div>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            保存
          </button>
          {saved && (
            <span className="muted small" role="status">
              保存しました
            </span>
          )}
        </div>
      </form>
      <ErrorBox error={error} />
    </section>
  );
}

// AIConnection はローカル LLM の接続先とモデル。接続先は本機（127.0.0.1、localhost、::1）に限る。
function AIConnection() {
  const [settings, setSettings] = useState<AISettings | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [judgeModel, setJudgeModel] = useState("");
  const [visionModel, setVisionModel] = useState("");
  const [models, setModels] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .getAISettings()
      .then((s) => {
        setSettings(s);
        setBaseUrl(s.baseUrl);
        setModel(s.model);
        setJudgeModel(s.judgeModel);
        setVisionModel(s.visionModel);
      })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  async function onFetchModels() {
    setError(null);
    setBusy(true);
    try {
      const r = await api.listAIModels(baseUrl);
      setModels(r.models);
      if (!model && r.models[0]) setModel(r.models[0]);
    } catch (e) {
      setModels(null);
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function onSave(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(false);
    setBusy(true);
    try {
      const s = await api.putAISettings(baseUrl.trim(), model.trim(), judgeModel.trim(), visionModel.trim());
      setSettings(s);
      setJudgeModel(s.judgeModel);
      setVisionModel(s.visionModel);
      setSaved(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (!settings) {
    return (
      <section className="panel">
        <h2>AI（ローカル LLM）</h2>
        <ErrorBox error={error} />
        {!error && <Loading />}
      </section>
    );
  }

  return (
    <section className="panel">
      <h2>AI（ローカル LLM）</h2>
      <p className="muted small">
        検出結果の解析に使う、この PC で動く LLM（Ollama など、OpenAI 互換 API）です。コードは外部に送りません。
      </p>
      <ul className="desc-list muted small">
        <li>接続先は 127.0.0.1、localhost、::1 に限ります。</li>
        <li>Docker で動かしている場合は、host.docker.internal も使えます。</li>
      </ul>
      <form className="settings-form" onSubmit={onSave}>
        <label>
          接続先の URL
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder={settings.defaultBaseUrl} size={40} required />
        </label>
        <div className="row">
          {/* biome-ignore lint/a11y/noLabelWithoutControl: 中の select か input（モデルの一覧を取れたかで切り替える）がこの label の入力になる */}
          <label>
            モデル
            {models && models.length > 0 ? (
              <select value={model} onChange={(e) => setModel(e.target.value)}>
                {!models.includes(model) && model && <option value={model}>{model}</option>}
                {models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            ) : (
              <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="例: gemma4:e4b" required />
            )}
          </label>
          <button type="button" onClick={onFetchModels} disabled={busy || !baseUrl}>
            モデルの一覧を取得
          </button>
        </div>
        {models?.length === 0 && <p className="warn small">モデルがありません。`ollama pull` でモデルを取得してください。</p>}
        <label>
          優先度の判定用のモデル
          <input value={judgeModel} onChange={(e) => setJudgeModel(e.target.value)} placeholder="nimble" />
        </label>
        <ul className="desc-list muted small">
          <li>構成図を考慮した優先度の判定に使います。</li>
          <li>
            文章を生成せず、選択肢から選ぶ判定用のモデル（Ollama の nimble など）を指定します。解析用のモデル（gemma など）は使えません。
          </li>
          <li>空にすると nimble になります。</li>
        </ul>
        <label>
          構成図の画像の読み取りに使うモデル
          <input value={visionModel} onChange={(e) => setVisionModel(e.target.value)} placeholder="qwen3.5:9b" />
        </label>
        <ul className="desc-list muted small">
          <li>構成図の画像（PNG、JPEG）から下書きを作るときに使います。画像を読めるモデルを指定します。</li>
          <li>空にすると qwen3.5:9b になります（検証では、つながりの読み違いが最も少なく、1枚あたり約70秒）。</li>
        </ul>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            保存
          </button>
          {saved && (
            <span className="muted small" role="status">
              保存しました
            </span>
          )}
        </div>
      </form>
      <ErrorBox error={error} />
    </section>
  );
}

// PromptEditor は解析に使うシステム指示を編集する。保存すると新しい版になり、前の版は残る。
// プロンプトの表示の切り替え。プレビューは Markdown として描くが、HTML にはしない（Markdown.tsx）。
type ViewMode = "edit" | "split" | "preview";
const viewModeLabel: Record<ViewMode, string> = { edit: "編集", split: "並べて表示", preview: "プレビュー" };

function PromptEditor() {
  const [mode, setMode] = useState<ViewMode>("split");
  const [versions, setVersions] = useState<Prompt[] | null>(null);
  const [text, setText] = useState("");
  const [viewing, setViewing] = useState<Prompt | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const l = await api.listPromptVersions(PROMPT_FINDING_ANALYSIS);
    setVersions(l.items);
    return l.items;
  }, []);

  useEffect(() => {
    load()
      .then((items) => setText(items[0]?.systemText ?? ""))
      .catch((e) => setError(errorMessage(e)));
  }, [load]);

  const latest = versions?.[0];
  const changed = latest !== undefined && text !== latest.systemText;

  async function onSave() {
    setError(null);
    setSaved(null);
    setBusy(true);
    try {
      const p = await api.createPromptVersion(PROMPT_FINDING_ANALYSIS, text);
      await load();
      setSaved(p.version);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>プロンプト（検出結果の解析）</h2>
      <p className="muted small">AI へのシステム指示です。</p>
      <ul className="desc-list muted small">
        <li>検出結果とコードは、この指示とは別のメッセージでデータとして渡します。</li>
        <li>出力の形式（JSON スキーマ）は固定で、形式に合わない出力は表示しません。</li>
        <li>保存すると新しい版になり、解析結果にはどの版を使ったかが残ります。</li>
      </ul>
      <ErrorBox error={error} />
      {versions === null && !error && <Loading />}
      {latest && (
        <div className="prompt-editor">
          <fieldset className="segmented plain-fieldset">
            <legend className="visually-hidden">表示の切り替え</legend>
            {(Object.keys(viewModeLabel) as ViewMode[]).map((m) => (
              <button key={m} type="button" aria-pressed={mode === m} onClick={() => setMode(m)}>
                {viewModeLabel[m]}
              </button>
            ))}
            {changed && <span className="pill pill-warn">未保存の変更があります</span>}
          </fieldset>
          <div className={`prompt-panes mode-${mode}`}>
            {mode !== "preview" && (
              <div className="prompt-pane">
                <label className="visually-hidden" htmlFor="prompt-text">
                  プロンプト
                </label>
                <textarea id="prompt-text" value={text} onChange={(e) => setText(e.target.value)} rows={22} spellCheck={false} />
              </div>
            )}
            {mode !== "edit" && (
              <div className="prompt-pane">
                <p className="pane-label">プレビュー（Markdown）</p>
                <Markdown text={text} className="prompt-preview" />
              </div>
            )}
          </div>
          <div className="row">
            <button type="button" className="primary" onClick={onSave} disabled={busy || !changed || text.trim() === ""}>
              新しい版として保存
            </button>
            <button type="button" onClick={() => setText(latest.systemText)} disabled={busy || !changed}>
              変更を取り消す
            </button>
            <span className="muted small">現在の版: v{latest.version}</span>
            {saved !== null && (
              <span className="muted small" role="status">
                v{saved} として保存しました
              </span>
            )}
          </div>
          <h3>版の履歴</h3>
          <ul className="prompt-versions">
            {versions?.map((p) => (
              <li key={p.id}>
                <span>
                  v{p.version}
                  {p.id === latest.id && "（現在）"}
                </span>
                <span className="muted small">{formatDate(p.createdAt)}</span>
                <button type="button" className="link" onClick={() => setViewing(viewing?.id === p.id ? null : p)}>
                  {viewing?.id === p.id ? "閉じる" : "表示"}
                </button>
                {p.id !== latest.id && (
                  <button type="button" className="link" onClick={() => setText(p.systemText)}>
                    この版を元に編集
                  </button>
                )}
                {viewing?.id === p.id && <Markdown text={p.systemText} className="prompt-view" />}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
