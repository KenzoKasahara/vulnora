import { createContext, useContext } from "react";
import { ApiError, type Me } from "./api";
import { formatDate, formatDateFull, formatDay, formatRelative, targetState } from "./format";

// MeContext は、ログインしている利用者。App が入れる。
export const MeContext = createContext<Me | null>(null);

// useRole は、ログインしている利用者のロールでできることを返す（Issue #80）。
// 画面は、できない操作のボタンを出さない。できるかどうかを最終的に決めるのはサーバーで、画面は案内のために使うだけ。
//   canEdit: メンバー以上（プロジェクトの作成と変更、取り込み、スキャン、ステータスの変更、文書、構成図、AI 解析の実行）
//   isAdmin: 管理者（プロジェクトの削除、設定の変更、利用者の管理）
export function useRole(): { me: Me | null; canEdit: boolean; isAdmin: boolean } {
  const me = useContext(MeContext);
  return { me, canEdit: me?.role === "member" || me?.role === "admin", isAdmin: me?.role === "admin" };
}

export const roleLabel: Record<Me["role"], string> = { admin: "管理者", member: "メンバー", viewer: "閲覧者" };

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    // ログインの失敗（login_failed）などは、サーバーの文言をそのまま出す。
    if (e.status === 401 && e.code === "unauthorized") return "ログインしていません。";
    return e.message;
  }
  return "予期しないエラーが発生しました";
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <p className="error" role="alert">
      {error}
    </p>
  );
}

export function Loading() {
  return <p className="muted">読み込み中…</p>;
}

// When は日時を「3時間前」のように出し、ホバーで秒までの日時を見せる。withAbsolute で「2026/11/13 13:12」も並べる。
export function When({ iso, withAbsolute = false }: { iso: string | null; withAbsolute?: boolean }) {
  if (!iso) return <span className="muted">—</span>;
  return (
    <time className="when" dateTime={iso} title={formatDateFull(iso)}>
      <span className="when-rel">{formatRelative(iso)}</span>
      {withAbsolute && <span className="when-abs">{formatDate(iso)}</span>}
    </time>
  );
}

// TargetDay は目標日と、その日までの残り日数を出す。7日以内は注意、過ぎたら警告の色にする（Issue #109）。
export function TargetDay({ ymd }: { ymd: string }) {
  const s = targetState(ymd);
  if (s.tone === "none") return <span className="muted">未設定</span>;
  return (
    <span className={`target target-${s.tone}`}>
      <time dateTime={ymd}>{formatDay(ymd)}</time>
      <span className="target-left">{s.label}</span>
    </span>
  );
}

// TargetHelp は、目標日の意味の説明。
export function TargetHelp() {
  return (
    <details className="hint">
      <summary>目標日とは</summary>
      <p>
        このプロジェクトの検出への対応を終えたい日です（リリース前の締め切りなど）。残り日数と、最新のスキャンでまだ片付いていない（未対応か対応中の）P0・P1
        の件数を、プロジェクトの画面に出します。
      </p>
      <p>過ぎても、データの削除などは何も起きません。決めていなければ空のままで構いません。</p>
    </details>
  );
}
