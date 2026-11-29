import type { Category, ScanStatus, Track, TrackStatus } from "./api";

export const categoryLabel: Record<Category, string> = {
  sast: "SAST",
  sca: "SCA",
  iac: "IaC",
  secrets: "Secrets",
};

// categoryGuide は、種別ごとの検出対象と、見つかったときにまずすること（Issue #280）。
// 検出結果の画面の「種別の見方」と、使い方のページの両方がこれを使う（文を2か所に書かない）。
// README の「見られる領域」と食い違わないようにする。ルールの数は書かない（ルールを足すと古くなるため。正は
// backend/internal/scan/rules/semgrep/vulnora.yaml と backend/internal/scan/tools.go）。
export type CategoryGuide = {
  category: Category;
  name: string;
  tool: string;
  finds: string;
  firstStep: string;
  caution: string;
};

export const categoryGuide: CategoryGuide[] = [
  {
    category: "sast",
    name: "SAST（コードの静的解析）",
    tool: "Semgrep",
    finds:
      "アプリのコードの危ない書き方。同梱の最小ルールだけを使い、主な対象は、eval、シェルを通したコマンドの実行、SQL の文字列連結、innerHTML、TLS の検証の無効化、弱いハッシュ。言語は Python、JavaScript・TypeScript、Go、Java、C・C++、C#。",
    firstStep:
      "eval、コマンドの実行、SQL、innerHTML は、外からの入力がそこに届くかを確かめ、届くならパラメータ化クエリや安全な API に書き換える。TLS の検証の無効化と弱いハッシュは、入力にかかわらず直す。",
    caution: "ルールが少ないので、0件でもコードに問題がないとは限らない。認可の抜けや、ルールにない書き方は拾わない。",
  },
  {
    category: "sca",
    name: "SCA（依存ライブラリ）",
    tool: "Trivy",
    finds:
      "依存ライブラリの既知の脆弱性（CVE）。ロックファイルやマニフェスト（package-lock.json、go.mod など）から版を読み、update-db で取った脆弱性 DB と照合する。",
    firstStep: "詳細に出る修正版に上げる。修正版がなければ、該当する機能を使わないようにするか、例外として理由を残す。",
    caution:
      "ロックファイルが無いと、版を判定できず見落とすことがある。新しく公開された脆弱性は、update-db のあとに「脆弱性 DB と照合し直す」で探す。コンテナイメージの OS パッケージは見ない。",
  },
  {
    category: "iac",
    name: "IaC（インフラの定義）",
    tool: "Checkov",
    finds:
      "Terraform、CloudFormation、Kubernetes、Dockerfile、GitHub Actions、Serverless Framework の定義ファイルの設定ミス（暗号化の無効、公開の設定、広すぎる IAM の権限、root での実行、特権コンテナなど）。",
    firstStep: "定義ファイルを直して、環境に反映し直す。動いている環境に同じ設定が残っていないかも確かめる。",
    caution: "見るのはリポジトリにある定義ファイルだけで、動いている環境の設定は見ない。Helm と Kustomize は対象外。",
  },
  {
    category: "secrets",
    name: "Secrets（シークレット）",
    tool: "Gitleaks",
    finds: "コードや設定に書かれた API キー、トークン、パスワード、秘密鍵。値は伏せて記録し、生の値は残さない。",
    firstStep:
      "まず、その鍵やトークンを無効にして発行し直す。コードから消すだけでは、Git の履歴やほかのコピーに残る。続けて、漏れていた間に不正に使われていないかを、発行元のログで確かめる。",
    caution:
      "重大度によらず P0 になる。取り込んだファイルだけを見て、Git の履歴は見ない。スキャンの条件でツールとしては外せないが、パスの条件で除いたファイルは調べない。",
  },
];

export const statusLabel: Record<ScanStatus, string> = {
  queued: "待機中",
  running: "実行中",
  succeeded: "完了",
  partial: "一部失敗",
  failed: "失敗",
};

export const trackStatusLabel: Record<TrackStatus, string> = {
  open: "未対応",
  in_progress: "対応中",
  fixed: "修正済み",
  accepted: "例外",
  false_positive: "誤検出",
};

// today は利用者の PC のタイムゾーンでの今日（YYYY-MM-DD）。期限の判定はバックエンドと同じく利用者の暦で行う。
export function today(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

// isOverdue は対応期限を過ぎていて、まだ片付いていない（未対応か対応中）かを返す。
export function isOverdue(t: Track | null): boolean {
  if (!t?.dueOn) return false;
  return (t.status === "open" || t.status === "in_progress") && t.dueOn < today();
}

export const severityLabel: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  unknown: "Unknown",
};

// 保存と API は UTC。表示時にブラウザのタイムゾーンへ変換する（CLAUDE.md 日付・タイムゾーン）。
// formatPercent は 0〜1 の値を百分率にする。小さい値がつぶれないよう、1% 未満は小数2桁まで出す。
export function formatPercent(v: number): string {
  const p = v * 100;
  return `${p >= 1 ? p.toFixed(1) : p.toFixed(2)}%`;
}

// formatDate は日時を「2026/11/13 13:12」の形にする。秒は読む邪魔になるので出さない（Issue #108）。
export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString("ja-JP", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

// formatDateFull は、秒まで含めた日時。ツールチップに出す。
export function formatDateFull(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString("ja-JP");
}

// formatRelative は、いまからどれだけ前かを返す。1週間より前は日付にする。
export function formatRelative(iso: string | null, now: number = Date.now()): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "—";
  const sec = Math.round((now - t) / 1000);
  if (sec < 0) return formatDate(iso); // 時計のずれ。未来の日時は、そのまま出す
  if (sec < 60) return "たった今";
  if (sec < 3600) return `${Math.floor(sec / 60)}分前`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}時間前`;
  if (sec < 7 * 86400) return `${Math.floor(sec / 86400)}日前`;
  return formatDate(iso).slice(0, 10);
}

// formatDay は「2027-03-31」（暦の日付）を「2027/03/31」にする。
export function formatDay(ymd: string): string {
  return /^\d{4}-\d{2}-\d{2}$/.test(ymd) ? ymd.replace(/-/g, "/") : ymd;
}

// daysUntil は、利用者の暦で今日から ymd までの日数。過ぎていれば負。
export function daysUntil(ymd: string, todayYmd: string = today()): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(ymd)) return null;
  return Math.round((Date.parse(`${ymd}T00:00:00Z`) - Date.parse(`${todayYmd}T00:00:00Z`)) / 86400000);
}

// targetState は、目標日までの残りを表す文言と状態（Issue #109）。soon は 7 日以内。
export type TargetState = { tone: "none" | "ok" | "soon" | "overdue"; label: string };
export function targetState(ymd: string, todayYmd: string = today()): TargetState {
  const d = daysUntil(ymd, todayYmd);
  if (d === null) return { tone: "none", label: "未設定" };
  if (d < 0) return { tone: "overdue", label: `${-d}日超過` };
  if (d === 0) return { tone: "soon", label: "今日" };
  return { tone: d <= 7 ? "soon" : "ok", label: `あと${d}日` };
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

export function isActive(s: ScanStatus): boolean {
  return s === "queued" || s === "running";
}

// toggle は、value を選択に加える・外す。返す値は order の並び順にそろえる（問い合わせと表示の順をそろえるため）。
export function toggle<T>(selected: readonly T[], value: T, order: readonly T[]): T[] {
  if (selected.includes(value)) return selected.filter((v) => v !== value);
  return order.filter((v) => v === value || selected.includes(v));
}
