import { useEffect, useState } from "react";
import { api, type AuditFilter, type AuditLog, type User } from "./api";
import { ErrorBox, Loading, errorMessage } from "./common";
import { formatDate, formatDateFull } from "./format";

const PAGE = 100;

// 操作の種類。値は操作の名前の先頭で、サーバーは先頭が一致するものに絞る。
export const ACTION_GROUPS: { value: string; label: string }[] = [
  { value: "", label: "すべて" },
  { value: "auth.", label: "ログイン" },
  { value: "user.", label: "利用者の管理" },
  { value: "token.", label: "API トークン" },
  { value: "totp.", label: "多要素認証" },
  { value: "project.", label: "プロジェクト" },
  { value: "upload.", label: "アップロード" },
  { value: "scan.", label: "スキャン" },
  { value: "finding.", label: "検出結果の対応" },
  { value: "analysis.", label: "AI の解析" },
  { value: "judgement.", label: "AI の判定" },
  { value: "ai.external.", label: "外部 AI への送信" },
  { value: "document.", label: "文書" },
  { value: "diagram.", label: "構成図" },
  { value: "report.", label: "レポート" },
  { value: "sbom.", label: "SBOM" },
  { value: "settings.", label: "設定" },
  { value: "credential.", label: "API キー" },
  { value: "prompt.", label: "プロンプト" },
];

// toFilter は、画面の入力（日付は YYYY-MM-DD、この PC の時刻で読む）を API の絞り込みにする。
// 終わりの日は、その日を含める（翌日の 0 時より前）。不正なら理由を返す。
export function toFilter(from: string, to: string, action: string, userId: string): AuditFilter | string {
  const start = from ? new Date(`${from}T00:00:00`) : null;
  let end: Date | null = null;
  if (to) {
    end = new Date(`${to}T00:00:00`);
    end.setDate(end.getDate() + 1);
  }
  if ((start && Number.isNaN(start.getTime())) || (end && Number.isNaN(end.getTime()))) return "日付が不正です";
  if (start && end && start >= end) return "始めの日は、終わりの日と同じか、それより前にしてください";
  return {
    from: start?.toISOString(),
    to: end?.toISOString(),
    action: action || undefined,
    userId: userId ? Number(userId) : undefined,
  };
}

// operator は、操作した人の表示。利用者を消したら番号しか残らない。利用者によらない操作は「システム」。
export function operator(a: AuditLog): string {
  if (a.username) return a.username;
  return a.userId === null ? "システム" : "削除済みの利用者";
}

// AuditLogSection は、監査ログを新しい順に見せる（Issue #332）。管理者だけに出す。
// 中身は文字としてだけ出し、HTML にしない。見たこと自体は監査ログに残らない。
export function AuditLogSection() {
  const [users, setUsers] = useState<User[]>([]);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [action, setAction] = useState("");
  const [userId, setUserId] = useState("");
  const [filter, setFilter] = useState<AuditFilter>({});
  const [items, setItems] = useState<AuditLog[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .listUsers()
      .then((l) => setUsers(l.items))
      .catch(() => {
        // 利用者の一覧が読めなくても、監査ログは見られる。絞り込みの選択肢が減るだけにする。
      });
  }, []);

  useEffect(() => {
    let alive = true;
    setItems(null);
    setError(null);
    api
      .listAuditLogs(filter, 0, PAGE)
      .then((l) => {
        if (!alive) return;
        setItems(l.items);
        setTotal(l.total);
      })
      .catch((e) => alive && setError(errorMessage(e)));
    return () => {
      alive = false;
    };
  }, [filter]);

  function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    const f = toFilter(from, to, action, userId);
    if (typeof f === "string") {
      setError(f);
      return;
    }
    setFilter(f);
  }

  async function more() {
    if (!items) return;
    setBusy(true);
    try {
      const l = await api.listAuditLogs(filter, items.length, PAGE);
      setItems([...items, ...l.items]);
      setTotal(l.total);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>監査ログ</h2>
      <p className="muted small">
        誰がいつ何をしたかの記録です。新しい順に出します。詳細には件数や形式だけが入り、シークレットや顧客のコードは入りません。
      </p>
      <form className="row audit-filter" onSubmit={onSubmit} aria-label="監査ログの絞り込み">
        <label>
          始めの日
          <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
        <label>
          終わりの日
          <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
        </label>
        <label>
          操作の種類
          <select value={action} onChange={(e) => setAction(e.target.value)}>
            {ACTION_GROUPS.map((g) => (
              <option key={g.value} value={g.value}>
                {g.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          利用者
          <select value={userId} onChange={(e) => setUserId(e.target.value)}>
            <option value="">すべて</option>
            {users.map((u) => (
              <option key={u.id} value={String(u.id)}>
                {u.username}
              </option>
            ))}
          </select>
        </label>
        <button type="submit">絞り込む</button>
      </form>
      <ErrorBox error={error} />
      {items === null && !error && <Loading />}
      {items && (
        <>
          <p className="muted small">{total} 件</p>
          {items.length === 0 ? (
            <p className="muted">該当する記録はありません。</p>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>日時</th>
                    <th>利用者</th>
                    <th>操作</th>
                    <th>対象</th>
                    <th>詳細</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((a) => (
                    <tr key={a.id}>
                      <td title={formatDateFull(a.createdAt)}>{formatDate(a.createdAt)}</td>
                      <td className={a.username ? undefined : "muted"}>{operator(a)}</td>
                      <td>
                        <code>{a.action}</code>
                      </td>
                      <td>{a.targetId ? `${a.targetType} #${a.targetId}` : a.targetType}</td>
                      <td className="audit-detail">{a.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {items.length < total && (
            <div className="row">
              <button type="button" onClick={() => void more()} disabled={busy}>
                さらに表示
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
