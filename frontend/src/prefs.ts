// 画面の案内（ツアーと、はじめてのチェックリスト）を見たかどうかを、ブラウザ（localStorage）に置く（Issue #209）。
// 利用者の ID ごとに分ける（同じブラウザをほかの利用者が使っても混ざらないように）。メールアドレスは置かない。
// 記録は便宜のためだけで、消えても（プライベートウィンドウ、サイトデータの削除）案内がもう一度出るだけ。
// サーバーには送らない。読み書きに失敗しても、画面は止めない。

const PREFIX = "vulnora.guide.";

function key(userId: number, name: string): string {
  return `${PREFIX}${userId}.${name}`;
}

export function readFlag(userId: number, name: string): boolean {
  try {
    return localStorage.getItem(key(userId, name)) === "1";
  } catch {
    return false;
  }
}

export function writeFlag(userId: number, name: string, on: boolean): void {
  try {
    if (on) localStorage.setItem(key(userId, name), "1");
    else localStorage.removeItem(key(userId, name));
  } catch {
    // 置けなくても、案内がもう一度出るだけ。
  }
}

// ツアーの名前。使い方のページの「ツアーをもう一度見る」で、まとめて消す。
export const TOURS = ["projects", "project", "findings"] as const;
export type TourName = (typeof TOURS)[number];

export const tourFlag = (name: TourName) => `tour.${name}`;

// はじめてのチェックリストのうち、サーバーのデータから分からない手順（結果を開いた、レポートを出した）と、閉じたこと。
export const FLAG_VIEWED_FINDINGS = "onboarding.viewedFindings";
export const FLAG_EXPORTED = "onboarding.exported";
export const FLAG_ONBOARDING_DISMISSED = "onboarding.dismissed";

export function resetTours(userId: number): void {
  for (const t of TOURS) writeFlag(userId, tourFlag(t), false);
}
