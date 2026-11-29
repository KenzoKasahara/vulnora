import { useCallback, useEffect, useState } from "react";
import { ApiError, api, type Analysis, type AnalysisCounts, type AnalysisStatus } from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";
import { formatDate } from "./format";
import { ExternalAIAction } from "./ExternalAI";

// AI の出力は提案として表示するだけで、検出結果の優先度やステータスは変えない（要件定義書 v3 制約事項）。
// AI の出力は HTML として描画せず、すべてテキストとして表示する。

export const analysisStatusLabel: Record<AnalysisStatus, string> = {
  queued: "AI 待機中",
  running: "AI 解析中",
  succeeded: "AI 解析済み",
  failed: "AI 失敗",
  canceled: "AI 中止",
};

const fpLabel: Record<string, string> = {
  low: "低い",
  medium: "中程度",
  high: "高い",
};

function isActive(s: AnalysisStatus | "" | undefined): boolean {
  return s === "queued" || s === "running";
}

function analyzeError(e: unknown): string {
  if (e instanceof ApiError && e.code === "ai_not_configured") {
    return `${e.message}（画面右上の「設定」）`;
  }
  return errorMessage(e);
}

// AIAnalysisPanel は検出結果1件の AI 解析を表示する。
export function AIAnalysisPanel({ findingId, onChange }: { findingId: number; onChange?: (s: AnalysisStatus) => void }) {
  const { canEdit } = useRole();
  const [items, setItems] = useState<Analysis[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [canceling, setCanceling] = useState(false);

  const load = useCallback(async () => {
    try {
      const l = await api.listAnalyses(findingId);
      setItems(l.items);
      if (l.items[0]) onChange?.(l.items[0].status);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [findingId, onChange]);

  useEffect(() => {
    setItems(null);
    setError(null);
    void load();
  }, [load]);

  const latest = items?.[0];
  const active = isActive(latest?.status);

  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [active, load]);

  async function onAnalyze() {
    setError(null);
    setStarting(true);
    try {
      await api.analyzeFinding(findingId);
      await load();
    } catch (e) {
      setError(analyzeError(e));
    } finally {
      setStarting(false);
    }
  }

  // 待機中・実行中の解析を中止する（Issue #140）。
  async function onCancel() {
    setError(null);
    setCanceling(true);
    try {
      await api.cancelFindingAnalyses(findingId);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCanceling(false);
    }
  }

  // 最新が失敗でも、それより前に成功した提案があれば表示する。
  const shown = items?.find((a) => a.status === "succeeded");

  return (
    <section className="ai-panel" aria-label="AI の提案">
      <div className="ai-head">
        <h3>AI の提案</h3>
        {canEdit && (
          <div className="ai-head-actions">
            {active && (
              <button type="button" onClick={onCancel} disabled={canceling}>
                中止
              </button>
            )}
            <button type="button" onClick={onAnalyze} disabled={starting || active || items === null}>
              {active ? "解析中…" : shown ? "もう一度解析" : "AI で解析"}
            </button>
          </div>
        )}
      </div>
      <ExternalAIAction findingId={findingId} disabled={starting || active || items === null} onQueued={() => void load()} />
      <ErrorBox error={error} />
      {latest && isActive(latest.status) && (
        <p className="muted small" role="status">
          {analysisStatusLabel[latest.status]}
          {latest.provider === "local"
            ? "（ローカル LLM。数十秒〜数分かかることがあります）"
            : `（外部 AI: ${latest.provider} / ${latest.model}）`}
        </p>
      )}
      {latest?.status === "failed" && (
        <p className="warn small" role="status">
          解析に失敗しました: {latest.error}
        </p>
      )}
      {latest?.status === "canceled" && (
        <p className="muted small" role="status">
          解析を中止しました。
          {latest.provider !== "local" &&
            " 外部 AI に送ったあとに中止した場合、内容は送られています。プロジェクトの画面の送信ログで確かめられます。"}
        </p>
      )}
      {shown && <AnalysisBody a={shown} />}
      {items?.length === 0 && (
        <p className="muted small">まだ解析していません。「AI で解析」は、コードを外部に送らず、ローカル LLM で解析します。</p>
      )}
    </section>
  );
}

function AnalysisBody({ a }: { a: Analysis }) {
  return (
    <div className="ai-body">
      <p className="ai-note small">AI による提案です。優先度やステータスは変わりません。内容を確かめてから判断してください。</p>
      <dl>
        <dt>要約</dt>
        <dd className="message">{a.summary}</dd>
        {a.impact && (
          <>
            <dt>影響</dt>
            <dd className="message">{a.impact}</dd>
          </>
        )}
        <dt>修正方針</dt>
        <dd className="message">{a.remediation}</dd>
        <dt>誤検出の可能性</dt>
        <dd className="message">
          {fpLabel[a.falsePositiveLikelihood] ?? "—"}
          {a.falsePositiveReason && `: ${a.falsePositiveReason}`}
        </dd>
        <dt>根拠</dt>
        <dd>
          {a.evidence.length === 0 ? (
            <span className="muted">—</span>
          ) : (
            <ul className="evidence">
              {a.evidence.map((e, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: 表示するだけの一覧で、並べ替えも追加もしない
                <li key={i}>
                  <code>
                    {e.filePath}:{e.line}
                  </code>{" "}
                  {e.note}
                </li>
              ))}
            </ul>
          )}
          {a.evidenceDropped > 0 && <p className="muted small">実在を確認できなかった根拠 {a.evidenceDropped}件は表示していません。</p>}
        </dd>
        <dt>参考にした文書</dt>
        <dd>
          {a.documentRefs.length === 0 ? (
            <span className="muted">—</span>
          ) : (
            <ul className="evidence">
              {a.documentRefs.map((r, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: 表示するだけの一覧で、並べ替えも追加もしない
                <li key={i}>
                  {r.name}
                  {r.heading && `「${r.heading}」`}{" "}
                  <span className="muted small">
                    {r.startLine}〜{r.endLine}行目
                  </span>
                </li>
              ))}
            </ul>
          )}
          <p className="muted small">
            プロジェクトの画面で「AI 解析に使う」を付けた文書のうち、この検出結果に関係する箇所だけを AI に渡しています。
          </p>
        </dd>
      </dl>
      <p className="muted small">
        {a.model} ・ プロンプト v{a.promptVersion} ・ {formatDate(a.finishedAt)}
      </p>
    </div>
  );
}

// AIBatchBar はスキャン単位の一括解析。優先度で対象を絞る。
export function AIBatchBar({ scanId, onProgress }: { scanId: number; onProgress: () => void }) {
  const [maxPriority, setMaxPriority] = useState(1);
  const [counts, setCounts] = useState<AnalysisCounts | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [canceling, setCanceling] = useState(false);

  const load = useCallback(async () => {
    try {
      setCounts(await api.countAnalyses(scanId));
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [scanId]);

  useEffect(() => {
    void load();
  }, [load]);

  const active = counts ? counts.queued + counts.running : 0;

  // 実行中は件数を取り直し、1件終わるたびに一覧も更新する。
  useEffect(() => {
    if (active === 0) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [active, load]);
  const done = counts ? counts.succeeded + counts.failed + counts.canceled : 0;
  useEffect(() => {
    if (done > 0) onProgress();
  }, [done, onProgress]);

  // 待ち行列に残っている解析と、実行中の1件をまとめて中止する（Issue #140）。
  async function onCancel() {
    setError(null);
    setMessage(null);
    setCanceling(true);
    try {
      const r = await api.cancelScanAnalyses(scanId);
      setMessage(`${r.canceled}件の解析を中止しました。`);
      await load();
      onProgress();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCanceling(false);
    }
  }

  async function onStart() {
    setError(null);
    setMessage(null);
    setStarting(true);
    try {
      const r = await api.analyzeScan(scanId, maxPriority);
      setMessage(
        r.queued === 0
          ? "対象の検出結果はすべて解析済みか、解析中です。"
          : `${r.queued}件を解析の待ち行列に入れました${r.queued >= r.limit ? `（1回の上限 ${r.limit}件）` : ""}。`,
      );
      await load();
      onProgress();
    } catch (e) {
      setError(analyzeError(e));
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="ai-batch">
      <label>
        AI で一括解析
        <select value={maxPriority} onChange={(e) => setMaxPriority(Number(e.target.value))}>
          <option value={0}>P0 だけ</option>
          <option value={1}>P0〜P1</option>
          <option value={2}>P0〜P2</option>
          <option value={3}>すべて</option>
        </select>
      </label>
      <button type="button" onClick={onStart} disabled={starting}>
        解析する
      </button>
      {active > 0 && (
        <button type="button" onClick={onCancel} disabled={canceling}>
          残りを中止
        </button>
      )}
      {counts && active + done > 0 && (
        <span className="muted small" role="status">
          解析済み {counts.succeeded} ・ 失敗 {counts.failed}
          {counts.canceled > 0 && ` ・ 中止 ${counts.canceled}`}
          {active > 0 && ` ・ 残り ${active}`}
        </span>
      )}
      {message && <span className="muted small">{message}</span>}
      <ErrorBox error={error} />
    </div>
  );
}
