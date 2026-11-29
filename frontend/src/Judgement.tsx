import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type AnalysisCounts, type Judgement } from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";
import { formatDate } from "./format";

// 構成図を考慮した優先度の判定（Issue #38）。
// 判定結果は提案として表示するだけで、検出結果の優先度やステータスは変えない（要件定義書 v3 制約事項）。
// 判定用のモデル（nimble）は選択肢と確信度だけを返すので、理由の文章は無い。該当する部品と外部公開の判定を根拠として見せる。

const exposureLabel: Record<string, string> = {
  external: "外部から届く",
  internal: "内部だけ",
  unknown: "不明",
};

function isActive(j: Judgement | undefined): boolean {
  return j?.status === "queued" || j?.status === "running";
}

function percent(v: number): string {
  return `${Math.round(v * 100)}%`;
}

function judgeError(e: unknown): string {
  if (e instanceof ApiError && e.code === "no_diagram") {
    return `${e.message}（プロジェクトの画面の「システム構成図」）`;
  }
  return errorMessage(e);
}

// JudgementPanel は検出結果1件の判定を表示する。判定が終わったら onDone を呼ぶ（一覧の「提案」を更新するため）。
export function JudgementPanel({ findingId, currentPriority, onDone }: { findingId: number; currentPriority: number; onDone: () => void }) {
  const { canEdit } = useRole();
  const [items, setItems] = useState<Judgement[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [canceling, setCanceling] = useState(false);
  const wasActive = useRef(false);

  const load = useCallback(async () => {
    try {
      setItems((await api.listJudgements(findingId)).items);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [findingId]);

  useEffect(() => {
    setItems(null);
    setError(null);
    wasActive.current = false;
    void load();
  }, [load]);

  const latest = items?.[0];
  const active = isActive(latest);

  useEffect(() => {
    if (active) {
      wasActive.current = true;
      const t = setInterval(() => void load(), 2000);
      return () => clearInterval(t);
    }
    if (wasActive.current) {
      wasActive.current = false;
      onDone();
    }
  }, [active, load, onDone]);

  async function onJudge() {
    setError(null);
    setStarting(true);
    try {
      await api.judgeFinding(findingId);
      await load();
    } catch (e) {
      setError(judgeError(e));
    } finally {
      setStarting(false);
    }
  }

  // 待機中・実行中の判定を中止する（Issue #140）。
  async function onCancel() {
    setError(null);
    setCanceling(true);
    try {
      await api.cancelFindingJudgements(findingId);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCanceling(false);
    }
  }

  // 最新が失敗でも、それより前に成功した提案があれば表示する。
  const shown = items?.find((j) => j.status === "succeeded");

  return (
    <section className="ai-panel" aria-label="構成を踏まえた優先度の提案">
      <div className="ai-head">
        <h3>構成を踏まえた優先度の提案</h3>
        {canEdit && (
          <div className="ai-head-actions">
            {active && (
              <button type="button" onClick={onCancel} disabled={canceling}>
                中止
              </button>
            )}
            <button type="button" onClick={onJudge} disabled={starting || active || items === null}>
              {active ? "判定中…" : shown ? "もう一度判定" : "構成図で判定"}
            </button>
          </div>
        )}
      </div>
      <ErrorBox error={error} />
      {active && (
        <p className="muted small" role="status">
          判定中（ローカル LLM。数秒〜数十秒かかります）
        </p>
      )}
      {latest?.status === "failed" && (
        <p className="warn small" role="status">
          判定に失敗しました: {latest.error}
        </p>
      )}
      {latest?.status === "canceled" && (
        <p className="muted small" role="status">
          判定を中止しました。
        </p>
      )}
      {shown && (
        <div className="ai-body">
          <p className="ai-note small">
            判定用のモデルによる提案です。優先度は自動では変わりません。採用するときは、上の「対応状況」で優先度を変更してください。
          </p>
          {shown.diagramInferred && (
            <p className="warn small" role="status">
              ソースからの推定で作った構成図をもとにした判定です。構成図が不完全な可能性があります。
            </p>
          )}
          <dl>
            <dt>提案の優先度</dt>
            <dd>
              <span className={`prio prio-${shown.priority}`}>P{shown.priority}</span>
              <span className="muted small"> 確信度 {percent(shown.priorityConfidence)}</span>
              {shown.priority === currentPriority ? (
                <span className="muted small">（いまの優先度と同じ）</span>
              ) : (
                <span className="small">（いまは P{currentPriority}）</span>
              )}
            </dd>
            <dt>該当する部品</dt>
            <dd>
              {shown.component || <span className="muted">不明</span>}
              {shown.componentConfidence > 0 && <span className="muted small"> 確信度 {percent(shown.componentConfidence)}</span>}
            </dd>
            <dt>外部からの到達</dt>
            <dd>
              {exposureLabel[shown.exposure] ?? "不明"}
              <span className="muted small"> 確信度 {percent(shown.exposureConfidence)}</span>
            </dd>
          </dl>
          <p className="muted small">
            {shown.model} ・ {formatDate(shown.finishedAt)}
          </p>
          <ul className="desc-list muted small">
            <li>確信度は、モデルがその選択肢をどれだけ強く選んだかの目安です。正しさの保証ではありません。</li>
            <li>理由の文章は出ません。</li>
          </ul>
        </div>
      )}
      {items?.length === 0 && (
        <>
          <p className="muted small">まだ判定していません。</p>
          <ul className="desc-list muted small">
            <li>構成図と検出結果（ルール、重大度、パスなど）を、この PC のローカル LLM に渡して判定します。</li>
            <li>コードの本文は含めません（ファイルパス、パッケージ名、IaC のリソース名は含みます）。</li>
          </ul>
        </>
      )}
    </section>
  );
}

// JudgementBatchBar はスキャン単位の一括判定。優先度で対象を絞る。
export function JudgementBatchBar({ scanId, onProgress }: { scanId: number; onProgress: () => void }) {
  const [maxPriority, setMaxPriority] = useState(1);
  const [counts, setCounts] = useState<AnalysisCounts | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [canceling, setCanceling] = useState(false);

  const load = useCallback(async () => {
    try {
      setCounts(await api.countJudgements(scanId));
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

  // 待ち行列に残っている判定と、実行中の1件をまとめて中止する（Issue #140）。
  async function onCancel() {
    setError(null);
    setMessage(null);
    setCanceling(true);
    try {
      const r = await api.cancelScanJudgements(scanId);
      setMessage(`${r.canceled}件の判定を中止しました。`);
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
      const r = await api.judgeScan(scanId, maxPriority);
      setMessage(
        r.queued === 0
          ? "対象の検出結果はすべて判定済みか、判定中です。"
          : `${r.queued}件を判定の待ち行列に入れました${r.queued >= r.limit ? `（1回の上限 ${r.limit}件）` : ""}。`,
      );
      await load();
    } catch (e) {
      setError(judgeError(e));
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="ai-batch">
      <label>
        構成図で優先度を一括判定
        <select value={maxPriority} onChange={(e) => setMaxPriority(Number(e.target.value))}>
          <option value={0}>P0 だけ</option>
          <option value={1}>P0〜P1</option>
          <option value={2}>P0〜P2</option>
          <option value={3}>すべて</option>
        </select>
      </label>
      <button type="button" onClick={onStart} disabled={starting}>
        判定する
      </button>
      {active > 0 && (
        <button type="button" onClick={onCancel} disabled={canceling}>
          残りを中止
        </button>
      )}
      {counts && active + done > 0 && (
        <span className="muted small" role="status">
          判定済み {counts.succeeded} ・ 失敗 {counts.failed}
          {counts.canceled > 0 && ` ・ 中止 ${counts.canceled}`}
          {active > 0 && ` ・ 残り ${active}`}
        </span>
      )}
      {message && <span className="muted small">{message}</span>}
      <ErrorBox error={error} />
    </div>
  );
}
