import { useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  PRIORITIES,
  api,
  type Finding,
  type FindingEvent,
  type MissingList,
  type Track,
  type TrackInput,
  type TrackStatus,
} from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";
import { categoryLabel, formatDate, isOverdue, trackStatusLabel } from "./format";

// 検出結果のステータス、例外、対応期限（Issue #15）。
// 変更するのは利用者の操作だけで、AI の解析結果からは変えない（要件定義書 v3 制約事項）。
// 理由やメモは HTML として描画せず、すべてテキストとして表示する。

const needsReason = (s: TrackStatus) => s === "accepted" || s === "false_positive";

function toInput(t: Track): TrackInput {
  return {
    status: t.status,
    statusReason: t.statusReason,
    exceptionExpiresOn: t.exceptionExpiresOn,
    priorityOverride: t.priorityOverride,
    priorityReason: t.priorityReason,
    note: t.note,
    dueOn: t.dueOn,
  };
}

function sameInput(a: TrackInput, b: TrackInput): boolean {
  return (Object.keys(a) as (keyof TrackInput)[]).every((k) => a[k] === b[k]);
}

// isRedetected は、修正済みにした後に終わったスキャンで、まだ検出されているかを返す。
// 修正済みにする前のスキャンを見ているときは印を付けない。
export function isRedetected(track: Track | null, scanFinishedAt: string | null): boolean {
  // 小数秒の桁数が揃わないため、文字列ではなく時刻として比べる。
  return !!track && track.status === "fixed" && !!scanFinishedAt && Date.parse(scanFinishedAt) > Date.parse(track.updatedAt);
}

// TrackStatusBadge は一覧に出すステータスと、期限切れ・再検出の印。
export function TrackStatusBadge({ track, scanFinishedAt }: { track: Track | null; scanFinishedAt: string | null }) {
  if (!track) return <span className="muted">—</span>;
  return (
    <span className="track-badges">
      <span className={`track-status ts-${track.status}`}>{trackStatusLabel[track.status]}</span>
      {isOverdue(track) && <span className="track-flag overdue">期限切れ</span>}
      {isRedetected(track, scanFinishedAt) && <span className="track-flag redetected">再検出</span>}
    </span>
  );
}

const fieldLabel: Record<FindingEvent["field"], string> = {
  status: "ステータス",
  priority: "優先度",
  note: "メモ",
  due_on: "対応期限",
  exception_expires_on: "例外の有効期限",
};

function eventValue(e: FindingEvent, v: string): string {
  if (e.field === "status") return trackStatusLabel[v as TrackStatus] ?? v;
  if (e.field === "priority") return v || "ツールの判定";
  return v || "なし";
}

function EventItem({ e }: { e: FindingEvent }) {
  return (
    <li>
      <span className="muted">
        {formatDate(e.createdAt)}
        {e.actor === "system" && "（自動）"}
        {e.userId !== null && `（${e.username || "削除済みの利用者"}）`}
      </span>{" "}
      {fieldLabel[e.field]}
      {e.field === "note" ? "を変更" : `: ${eventValue(e, e.oldValue)} → ${eventValue(e, e.newValue)}`}
      {e.reason && <div className="event-reason">{e.reason}</div>}
    </li>
  );
}

// TrackPanel は検出結果1件のステータスなどを編集する。
export function TrackPanel({
  finding,
  scanFinishedAt,
  onSaved,
}: {
  finding: Finding;
  scanFinishedAt: string | null;
  onSaved: (findingId: number, t: Track) => void;
}) {
  const { canEdit } = useRole();
  const [saved, setSaved] = useState<TrackInput | null>(null);
  const [form, setForm] = useState<TrackInput | null>(null);
  const [events, setEvents] = useState<FindingEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (!finding.track) return;
    api
      .getTrack(finding.id)
      .then((d) => {
        setSaved(toInput(d.track));
        setForm(toInput(d.track));
        setEvents(d.events);
      })
      .catch((e) => setError(errorMessage(e)));
  }, [finding.id, finding.track]);

  if (!finding.track) {
    return (
      <section className="track-panel">
        <h3>対応状況</h3>
        <p className="muted">この検出結果は、ステータス管理を入れる前のスキャンのものです。再スキャンすると、ステータスを付けられます。</p>
      </section>
    );
  }
  if (!form || !saved) {
    return (
      <section className="track-panel">
        <h3>対応状況</h3>
        <ErrorBox error={error} />
      </section>
    );
  }

  const set = (patch: Partial<TrackInput>) => {
    setDone(false);
    setForm((f) => (f ? { ...f, ...patch } : f));
  };
  const setStatus = (status: TrackStatus) => set({ status, exceptionExpiresOn: status === "accepted" ? form.exceptionExpiresOn : "" });
  const overridden = form.priorityOverride !== null;
  const changed = !sameInput(form, saved);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const d = await api.putTrack(finding.id, { ...form, priorityReason: overridden ? form.priorityReason : "" });
      setSaved(toInput(d.track));
      setForm(toInput(d.track));
      setEvents(d.events);
      setDone(true);
      onSaved(finding.id, d.track);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="track-panel">
      <h3>対応状況</h3>
      {isRedetected(finding.track, scanFinishedAt) && (
        <p className="warn">修正済みにした後のスキャンでも検出されています。修正が反映されているか確かめてください。</p>
      )}
      {isOverdue(finding.track) && <p className="warn">対応期限（{finding.track.dueOn}）を過ぎています。</p>}
      {!canEdit && <p className="muted small">閲覧者は、対応状況を変更できません。</p>}
      <form onSubmit={save}>
        {/* 閲覧者には、入力欄を使えない状態で見せる（fieldset の disabled で、中の入力欄がまとめて無効になる）。 */}
        <fieldset className="track-form plain-fieldset" disabled={!canEdit}>
          <label>
            ステータス
            <select value={form.status} onChange={(e) => setStatus(e.target.value as TrackStatus)}>
              {(Object.keys(trackStatusLabel) as TrackStatus[]).map((s) => (
                <option key={s} value={s}>
                  {trackStatusLabel[s]}
                </option>
              ))}
            </select>
          </label>
          <label>
            理由{needsReason(form.status) ? "（必須）" : "（任意）"}
            <textarea
              rows={2}
              value={form.statusReason}
              maxLength={2000}
              required={needsReason(form.status)}
              onChange={(e) => set({ statusReason: e.target.value })}
              placeholder={form.status === "accepted" ? "例: 社内ネットワークからしか到達できないため、次の改修まで受け入れる" : undefined}
            />
          </label>
          {form.status === "accepted" && (
            <label>
              例外の有効期限（任意。この日を過ぎると未対応に戻る）
              <input type="date" value={form.exceptionExpiresOn} onChange={(e) => set({ exceptionExpiresOn: e.target.value })} />
            </label>
          )}
          <label>
            対応期限（任意）
            <input type="date" value={form.dueOn} onChange={(e) => set({ dueOn: e.target.value })} />
          </label>
          <label>
            優先度
            <select
              value={form.priorityOverride ?? ""}
              onChange={(e) => set({ priorityOverride: e.target.value === "" ? null : Number(e.target.value) })}
            >
              <option value="">ツールの判定（P{finding.priority}）</option>
              {PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  P{p} に変更
                </option>
              ))}
            </select>
          </label>
          {overridden && (
            <label>
              優先度を変えた理由（必須）
              <input
                type="text"
                value={form.priorityReason}
                maxLength={2000}
                required
                onChange={(e) => set({ priorityReason: e.target.value })}
              />
            </label>
          )}
          <label>
            メモ（対応方針）
            <textarea rows={3} value={form.note} maxLength={10000} onChange={(e) => set({ note: e.target.value })} />
          </label>
          {canEdit && (
            <div className="row">
              <button type="submit" disabled={saving || !changed}>
                {saving ? "保存中…" : "保存"}
              </button>
              {changed && (
                <button type="button" className="link" onClick={() => setForm(saved)}>
                  元に戻す
                </button>
              )}
              {done && !changed && <span className="muted">保存しました</span>}
            </div>
          )}
        </fieldset>
      </form>
      <ErrorBox error={error} />
      {events.length > 0 && (
        <details className="track-history">
          <summary>変更履歴（{events.length}件）</summary>
          <ul>
            {events.map((e) => (
              <EventItem key={e.id} e={e} />
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

// MissingFindings は前回のスキャンにあって今回は検出されなかったものを表示する。修正済みへの自動変更はしない。
export function MissingFindings({ scanId, reloadKey, onSelect }: { scanId: number; reloadKey: number; onSelect: (f: Finding) => void }) {
  const [list, setList] = useState<MissingList | null>(null);
  const [error, setError] = useState<string | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey は、親が読み直しを頼むための値（値そのものは使わない）
  useEffect(() => {
    api
      .listMissing(scanId, { offset: 0, limit: 500 })
      .then(setList)
      .catch((e) => setError(errorMessage(e)));
  }, [scanId, reloadKey]);

  if (error) return <ErrorBox error={error} />;
  if (!list || list.total === 0) return null;
  return (
    <details className="missing">
      <summary>
        前回のスキャン（#{list.previousScanId}）にあって、今回は検出されなかったもの: {list.total}件
      </summary>
      <ul className="desc-list muted">
        <li>直ったか、ファイルが消えたか、コードが変わって別の検出になった可能性があります。</li>
        <li>直ったことを確かめたら、ステータスを「修正済み」にしてください（自動では変えません）。</li>
        <li>失敗したツールの検出は含めていません。</li>
      </ul>
      <table className="table findings">
        <thead>
          <tr>
            <th>優先度</th>
            <th>対応状況</th>
            <th>種別</th>
            <th>内容</th>
            <th>場所（前回）</th>
          </tr>
        </thead>
        <tbody>
          {list.items.map((f) => (
            <tr
              key={f.id}
              className={`prio-row-${f.effectivePriority}`}
              onClick={() => onSelect(f)}
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onSelect(f);
                }
              }}
            >
              <td>
                <span className={`prio prio-${f.effectivePriority}`}>P{f.effectivePriority}</span>
              </td>
              <td>
                <span className={`track-status ts-${f.track?.status ?? "open"}`}>{trackStatusLabel[f.track?.status ?? "open"]}</span>
              </td>
              <td>{categoryLabel[f.category]}</td>
              <td className="title-cell">{f.title}</td>
              <td className="path-cell">
                <code>{f.startLine ? `${f.filePath}:${f.startLine}` : f.filePath || "—"}</code>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.total > list.items.length && <p className="muted">先頭の {list.items.length} 件だけを表示しています。</p>}
    </details>
  );
}
