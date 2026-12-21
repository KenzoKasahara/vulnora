import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  CLASSIFICATIONS,
  MAX_SEND_LEVEL,
  SEND_LEVELS,
  api,
  type Classification,
  type ExternalAISettings,
  type ExternalAISettingsInput,
  type Project,
  type SendLevel,
  type Transmission,
} from "./api";
import { ErrorBox, Loading, errorMessage, useRole } from "./common";
import { formatBytes, formatDate } from "./format";

// 外部 AI への送信の設定と送信ログの画面（Issue #6。要件定義書 v4「AIへの送信範囲」）。
// 送ってよいかを決めるのはサーバーで、画面は案内と入力のために使うだけ。

export const sendLevelLabel: Record<SendLevel, string> = {
  none: "送信しない",
  metadata: "メタデータだけ（ルール ID、CVE、パス、パッケージ名、IaC のリソース名など。コードの本文は含めない）",
  snippet: "コード片（検出箇所の前後最大 30 行。決まった形式のシークレットは伏せる）",
  full: "ファイル全体と文書（決まった形式のシークレットは伏せる）",
};

const transmissionStatusLabel: Record<Transmission["status"], string> = {
  previewed: "プレビューのみ（未送信）",
  confirmed: "確認済み（送信待ち）",
  sent: "送信済み",
  failed: "中止",
};

const levelRank: Record<SendLevel, number> = { none: 0, metadata: 1, snippet: 2, full: 3 };

/** allowedLevels は、機密区分 c で選べる送信レベルを返す。 */
export function allowedLevels(c: Classification): SendLevel[] {
  return SEND_LEVELS.filter((l) => levelRank[l] <= levelRank[MAX_SEND_LEVEL[c]]);
}

// AIPolicySection は、プロジェクトの機密区分と送信レベル（変えられるのは管理者だけ）と、送信ログを表示する。
export function AIPolicySection({ project, onSaved }: { project: Project; onSaved: (p: Project) => void }) {
  const { isAdmin } = useRole();
  const [editing, setEditing] = useState(false);
  const [classification, setClassification] = useState<Classification>(project.classification);
  const [sendLevel, setSendLevel] = useState<SendLevel>(project.sendLevel);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function onClassChange(c: Classification) {
    setClassification(c);
    // 区分の上限を超える送信レベルは、上限まで下げる。
    if (levelRank[sendLevel] > levelRank[MAX_SEND_LEVEL[c]]) setSendLevel(MAX_SEND_LEVEL[c]);
  }

  async function onSave(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.putAIPolicy(project.id, classification, sendLevel));
      setEditing(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h2>外部 AI への送信</h2>
      <p className="muted small">外部の AI（OpenAI、Anthropic など）に、このプロジェクトから送ってよい範囲です。</p>
      <ul className="desc-list muted small" aria-label="機密区分ごとの上限">
        <li>C3: 送信しない（既定。上限は変えられません）</li>
        <li>C2・C1: コード片まで</li>
        <li>C0: ファイル全体と文書まで</li>
        <li>送る前には、毎回送る内容のプレビューを表示し、確認を求めます。</li>
      </ul>
      {editing ? (
        <form className="inline-form" onSubmit={onSave}>
          <label>
            機密区分
            <select value={classification} onChange={(e) => onClassChange(e.target.value as Classification)}>
              {CLASSIFICATIONS.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </label>
          <label>
            送信レベル
            <select value={sendLevel} onChange={(e) => setSendLevel(e.target.value as SendLevel)}>
              {allowedLevels(classification).map((l) => (
                <option key={l} value={l}>
                  {sendLevelLabel[l]}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={busy}>
            保存
          </button>
          <button type="button" className="link" onClick={() => setEditing(false)} disabled={busy}>
            やめる
          </button>
          <ErrorBox error={error} />
        </form>
      ) : (
        <p>
          機密区分: {project.classification} / 送信レベル: {sendLevelLabel[project.sendLevel]}{" "}
          {isAdmin && (
            <button
              type="button"
              className="link"
              onClick={() => {
                setClassification(project.classification);
                setSendLevel(project.sendLevel);
                setEditing(true);
              }}
            >
              変更
            </button>
          )}
        </p>
      )}
      <TransmissionLog projectId={project.id} />
    </>
  );
}

// TransmissionLog は、プロジェクトの送信ログ（新しい順に20件）。送った内容は表示しない。
function TransmissionLog({ projectId }: { projectId: number }) {
  const [items, setItems] = useState<Transmission[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .listTransmissions(projectId)
      .then((r) => setItems(r.items))
      .catch((e) => setError(errorMessage(e)));
  }, [projectId]);

  useEffect(load, [load]);

  if (error) return <ErrorBox error={error} />;
  if (!items) return <Loading />;
  if (items.length === 0) return <p className="muted small">外部 AI に送った記録はありません。</p>;
  return (
    <table className="small">
      <caption className="muted">送信ログ（新しい順に 20 件）</caption>
      <thead>
        <tr>
          <th>日時</th>
          <th>検出結果</th>
          <th>送信先</th>
          <th>送信レベル</th>
          <th>大きさ</th>
          <th>状態</th>
        </tr>
      </thead>
      <tbody>
        {items.map((t) => (
          <tr key={t.id}>
            <td>{formatDate(t.sentAt ?? t.createdAt)}</td>
            <td>#{t.findingId}</td>
            <td>
              {t.provider} / {t.model}
            </td>
            <td>
              {t.classification} / {t.sendLevel}
            </td>
            <td>{formatBytes(t.payloadBytes)}</td>
            <td>
              {transmissionStatusLabel[t.status]}
              {t.error && <span className="warn"> {t.error}</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ExternalAISection は、外部 AI への送信の有効・無効と、呼び出しの上限（Issue #7）。設定の画面の管理者向けの部分に置く。
export function ExternalAISection() {
  const [settings, setSettings] = useState<ExternalAISettings | null>(null);
  const [tokens, setTokens] = useState("");
  const [requests, setRequests] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  const apply = (s: ExternalAISettings) => {
    setSettings(s);
    setTokens(String(s.limits.maxTokensPerRequest));
    setRequests(String(s.limits.maxRequestsPerDay));
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: 最初の表示のときだけ読む
  useEffect(() => {
    api
      .getExternalAISettings()
      .then(apply)
      .catch((e) => setError(errorMessage(e)));
  }, []);

  async function save(input: ExternalAISettingsInput) {
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      apply(await api.putExternalAISettings(input));
      return true;
    } catch (e) {
      setError(errorMessage(e));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function onSaveLimits(e: FormEvent) {
    e.preventDefault();
    const t = Number(tokens);
    const r = Number(requests);
    if (!Number.isInteger(t) || !Number.isInteger(r)) {
      setError("上限は整数で入力してください");
      return;
    }
    if (await save({ maxTokensPerRequest: t, maxRequestsPerDay: r })) setSaved(true);
  }

  return (
    <section className="panel">
      <h2>AI（外部への送信）</h2>
      <p className="muted small">外部の AI に検出結果を送れるようにします（既定は無効）。</p>
      <ul className="desc-list muted small">
        <li>有効にしても、送れるのは機密区分と送信レベルで許したプロジェクトだけです。</li>
        <li>送る前には、毎回プレビューと確認を求めます。</li>
      </ul>
      <ErrorBox error={error} />
      {!settings ? (
        !error && <Loading />
      ) : (
        <>
          <label className="check">
            <input type="checkbox" checked={settings.enabled} disabled={busy} onChange={(e) => void save({ enabled: e.target.checked })} />
            外部 AI への送信を有効にする
          </label>
          <ExternalProviderForm settings={settings} onSaved={apply} />
          <h3>呼び出しの上限</h3>
          <p className="muted small">意図しない費用を防ぐための上限です。</p>
          <ul className="desc-list muted small">
            <li>上限に達すると、送らずにエラーを表示します。</li>
            <li>回数は、このサーバーの日付で数えます。送信待ちのものと、応答が失敗したものも数えます。</li>
            <li>ローカル LLM には上限をかけません。</li>
          </ul>
          <p role="status">
            きょうの使用量: {settings.limits.today.requests} / {settings.limits.maxRequestsPerDay} 回
            {settings.limits.today.pending > 0 && `（ほかに送信待ち ${settings.limits.today.pending} 件）`}、トークン 入力{" "}
            {settings.limits.today.inputTokens.toLocaleString()} / 出力 {settings.limits.today.outputTokens.toLocaleString()}
          </p>
          <form className="settings-form" onSubmit={onSaveLimits}>
            <div className="row">
              <label>
                1回あたりの最大トークン数（入力と出力の合計。2,000〜100,000）
                <input value={tokens} onChange={(e) => setTokens(e.target.value)} inputMode="numeric" size={8} required />
              </label>
              <label>
                1日の最大リクエスト数（1〜1,000）
                <input value={requests} onChange={(e) => setRequests(e.target.value)} inputMode="numeric" size={6} required />
              </label>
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
        </>
      )}
    </section>
  );
}

const providerLabel: Record<string, string> = { openai: "OpenAI", anthropic: "Anthropic" };

// apiKeyStoreText は、API キーの保存先ごとの、入力欄の説明と注意書き（Issue #445）。
const apiKeyStoreText: Record<ExternalAISettings["apiKeyStore"], { label: string; note: string } | null> = {
  keyring: {
    label: "API キー（OS の資格情報ストアに保存します。画面には表示しません）",
    note: "資格情報ストアが使えない環境では保存できません。そのときは、送るたびに入力します。",
  },
  sealed: {
    label: "API キー（このサーバーの鍵で暗号化して DB に保存します。画面には表示しません）",
    note: "暗号化の鍵を失くすと、保存した API キーを読めなくなります。鍵も DB と一緒にバックアップしてください。",
  },
  none: null,
};

// ExternalProviderForm は、送信先のプロバイダとモデル、API キー（Issue #101）。API キーの値は画面に出さない。
function ExternalProviderForm({ settings, onSaved }: { settings: ExternalAISettings; onSaved: (s: ExternalAISettings) => void }) {
  const [provider, setProvider] = useState(settings.provider || settings.providers[0] || "");
  const [model, setModel] = useState(settings.model);
  const [apiKey, setApiKey] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const storeText = apiKeyStoreText[settings.apiKeyStore] ?? null;

  async function run(f: () => Promise<ExternalAISettings>, done: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      onSaved(await f());
      setNotice(done);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  function onSaveConfig(e: FormEvent) {
    e.preventDefault();
    void run(() => api.putExternalAISettings({ provider, model: model.trim() }), "送信先を保存しました");
  }

  function onSaveKey(e: FormEvent) {
    e.preventDefault();
    void run(async () => {
      const s = await api.putExternalAPIKey(settings.provider, apiKey);
      setApiKey("");
      return s;
    }, "API キーを保存しました");
  }

  function onDeleteKey() {
    if (!confirm(`${providerLabel[settings.provider] ?? settings.provider} の API キーを削除します。`)) return;
    void run(async () => {
      await api.deleteExternalAPIKey(settings.provider);
      return api.getExternalAISettings();
    }, "API キーを削除しました");
  }

  return (
    <>
      <h3>送信先</h3>
      <ul className="desc-list muted small">
        <li>通信するのは api.openai.com と api.anthropic.com だけです。</li>
        <li>モデルは、JSON スキーマでの出力に対応したものを指定します（例: Anthropic は claude-opus-5-5）。</li>
        <li>プロバイダやモデルを変えると、作ってあったプレビューは送れなくなります。</li>
      </ul>
      <form className="settings-form" onSubmit={onSaveConfig}>
        <div className="row">
          <label>
            プロバイダ
            <select value={provider} onChange={(e) => setProvider(e.target.value)}>
              {settings.providers.map((p) => (
                <option key={p} value={p}>
                  {providerLabel[p] ?? p}
                </option>
              ))}
            </select>
          </label>
          <label>
            モデル
            <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="claude-opus-5-5" required spellCheck={false} />
          </label>
          <button type="submit" disabled={busy}>
            送信先を保存
          </button>
        </div>
      </form>
      {settings.configured && !storeText && (
        <p className="small" role="status">
          API キーの保存先がありません。送るたびに入力します。
        </p>
      )}
      {settings.configured && storeText && (
        <>
          <p className="small" role="status">
            {providerLabel[settings.provider] ?? settings.provider} の API キー:{" "}
            {settings.apiKeySaved ? "保存済み" : "未保存（送るときに入力します）"}
          </p>
          <form className="settings-form" onSubmit={onSaveKey}>
            <div className="row">
              <label>
                {storeText.label}
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  required
                />
              </label>
              <button type="submit" disabled={busy}>
                API キーを保存
              </button>
              {settings.apiKeySaved && (
                <button type="button" className="danger" onClick={onDeleteKey} disabled={busy}>
                  API キーを削除
                </button>
              )}
            </div>
          </form>
          <ul className="desc-list muted small">
            <li>{storeText.note}</li>
            <li>漏れたおそれがあるときは、プロバイダ側でキーを無効にしてから、ここで削除します。</li>
          </ul>
        </>
      )}
      <ErrorBox error={error} />
      {notice && (
        <p className="muted small" role="status">
          {notice}
        </p>
      )}
    </>
  );
}
