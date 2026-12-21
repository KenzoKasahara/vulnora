// バックエンド API の型とクライアント。型は backend/internal/store の JSON に合わせて手書きしている。

export type Category = "sast" | "sca" | "iac" | "secrets";
export type ScanStatus = "queued" | "running" | "succeeded" | "partial" | "failed";

export interface Project {
  id: number;
  name: string;
  /** 目標日（YYYY-MM-DD）。修正を終えたい日（Issue #109）。未設定なら空。 */
  targetDate: string;
  /** 目標日が今日（PC のタイムゾーン）より前なら true。判定はバックエンドが行う。 */
  targetOverdue: boolean;
  /** 機密区分（Issue #6）。既定は C3。変えられるのは管理者だけ。 */
  classification: Classification;
  /** 外部 AI への送信レベル（Issue #6）。既定は none（送信しない）。 */
  sendLevel: SendLevel;
  createdAt: string;
  updatedAt: string;
}

// 機密区分と送信レベル（Issue #6。要件定義書 v4「AIへの送信範囲」）。
export type Classification = "C0" | "C1" | "C2" | "C3";
export type SendLevel = "none" | "metadata" | "snippet" | "full";
export const CLASSIFICATIONS: Classification[] = ["C0", "C1", "C2", "C3"];
export const SEND_LEVELS: SendLevel[] = ["none", "metadata", "snippet", "full"];
/** 機密区分ごとの送信レベルの上限。最終的な判定はサーバーが行う。 */
export const MAX_SEND_LEVEL: Record<Classification, SendLevel> = { C0: "full", C1: "snippet", C2: "snippet", C3: "none" };

// 外部 AI への送信の設定（Issue #6）。プロバイダの設定は Issue #101。
export interface ExternalAISettings {
  enabled: boolean;
  configured: boolean;
  provider: string;
  model: string;
  // 選べるプロバイダと、いまのプロバイダの API キーを保存してあるか（Issue #101）。キーの値は返らない。
  providers: string[];
  apiKeySaved: boolean;
  // API キーの保存先（Issue #445）。keyring は OS の資格情報ストア、sealed は鍵で暗号化して DB、none は保存先が無い。
  apiKeyStore: "keyring" | "sealed" | "none";
  // 呼び出しの上限ときょうの使用量（Issue #7）。
  limits: ExternalAILimits;
}

// 外部 AI に送る内容のプレビュー（Issue #6、#101）。system と user が、送る内容のすべて。
export interface ExternalPreview {
  transmission: Transmission;
  system: string;
  user: string;
}

export interface ExternalAILimits {
  maxTokensPerRequest: number;
  maxRequestsPerDay: number;
  today: { requests: number; pending: number; inputTokens: number; outputTokens: number };
}

export type ExternalAISettingsInput = {
  enabled?: boolean;
  provider?: string;
  model?: string;
  maxTokensPerRequest?: number;
  maxRequestsPerDay?: number;
};

// 外部送信の記録（送信ログ）。送った内容は含まない。
export interface Transmission {
  id: number;
  projectId: number;
  findingId: number;
  analysisId: number | null;
  userId: number | null;
  provider: string;
  model: string;
  classification: Classification;
  sendLevel: SendLevel;
  status: "previewed" | "confirmed" | "sent" | "failed";
  payloadSha256: string;
  payloadBytes: number;
  estimatedTokens: number;
  inputTokens: number;
  outputTokens: number;
  error: string;
  expiresAt: string;
  confirmedAt: string | null;
  sentAt: string | null;
  createdAt: string;
}

export interface Upload {
  id: number;
  projectId: number;
  originalName: string;
  // git は Git の URL から取り込んだもの（Issue #73。取り込みは #194 で削除した。前に取り込んだ版に残る）。
  // originalName は「URL（ブランチ @ コミット）」。
  kind: "zip" | "tar.gz" | "file" | "git";
  sizeBytes: number;
  sha256: string;
  fileCount: number;
  skippedCount: number;
  createdAt: string;
}

export interface ScanTask {
  id: number;
  tool: string;
  category: Category;
  status: ScanStatus;
  image: string;
  exitCode: number | null;
  findingCount: number;
  error: string;
  startedAt: string | null;
  finishedAt: string | null;
  // 何回目の実行か。失敗したツールを再実行する（Issue #54）たびに増える。
  attempt: number;
}

export interface Counts {
  p0: number;
  p1: number;
  p2: number;
  p3: number;
  total: number;
}

export interface ScanRun {
  id: number;
  projectId: number;
  status: ScanStatus;
  error: string;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
  tasks: ScanTask[];
  counts: Counts;
  // スキャンで使った EPSS・KEV のデータと閾値（Issue #52）。データを取得していなければ空文字と null。
  epssDate: string;
  kevVersion: string;
  epssThreshold: number | null;
  // recheck は、コードを読み直さず、SBOM と脆弱性 DB の照合だけをやり直したもの（Issue #76）。
  kind: "scan" | "recheck";
  // 再照合の元のスキャン。全体のスキャンは null。
  baseRunId: number | null;
  // SBOM を残してあり、再照合の元にできるか。
  hasSbom: boolean;
  // スキャンで使った条件（Issue #248）。条件で絞っていなければ null。
  scope: ScanScope | null;
}

// スキャンの対象を絞る条件（Issue #248）。パターンは各アップロードの展開先（uN/）の中のパス。
// tools は Category の部分集合で、"secrets" を必ず含む（外せない）。検証はバックエンドが行う。
export interface ScanScope {
  include: string[];
  exclude: string[];
  tools: Category[];
}

export interface Finding {
  id: number;
  scanRunId: number;
  tool: string;
  category: Category;
  ruleId: string;
  title: string;
  message: string;
  severity: string;
  priority: number;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  packageName: string;
  installedVersion: string;
  fixedVersion: string;
  cveId: string;
  referenceUrl: string;
  // 30日以内に悪用される確率（EPSS、0〜1）。スキャンの時点のデータに無ければ null（Issue #52）。
  epss: number | null;
  // スキャンの時点で CISA の KEV（悪用が確認された脆弱性）に載っていれば true。
  kev: boolean;
  // EPSS・KEV で優先度を上げた理由。上げていなければ空文字。priority は上げた後の値。
  priorityBoost: "kev" | "epss" | "";
  // 最新の AI 解析の状態。解析していなければ空文字。
  aiStatus: AnalysisStatus | "";
  // 構成図を考慮した判定（Issue #38）の、最新の成功したものの優先度（0〜3）。無ければ null。提案であり、priority と effectivePriority には影響しない。
  suggestedPriority: number | null;
  // 前回のスキャンに無かった検出なら true。比べる前回が無いときは false。
  isNew: boolean;
  // 利用者が上書きした優先度があればそれ、無ければ priority。
  effectivePriority: number;
  // ステータスなどの管理情報。Issue #15 より前のスキャンの検出結果では null。
  track: Track | null;
}

export type TrackStatus = "open" | "in_progress" | "fixed" | "accepted" | "false_positive";

// 「同じ検出」ごとの管理情報。再スキャンしても引き継がれる。
export interface Track {
  id: number;
  status: TrackStatus;
  statusReason: string;
  exceptionExpiresOn: string; // YYYY-MM-DD。無ければ空文字
  priorityOverride: number | null;
  priorityReason: string;
  note: string;
  dueOn: string; // YYYY-MM-DD。無ければ空文字
  updatedAt: string;
}

export interface TrackInput {
  status: TrackStatus;
  statusReason: string;
  exceptionExpiresOn: string;
  priorityOverride: number | null;
  priorityReason: string;
  note: string;
  dueOn: string;
}

export interface FindingEvent {
  id: number;
  field: "status" | "priority" | "note" | "due_on" | "exception_expires_on";
  oldValue: string;
  newValue: string;
  reason: string;
  actor: "user" | "system";
  /** 操作した利用者。ログインの導入（Issue #79）より前の操作と、システムの操作では null。 */
  userId: number | null;
  /** 操作した利用者の名前。利用者を消したあとは空。 */
  username: string;
  createdAt: string;
}

export interface TrackDetail {
  track: Track;
  events: FindingEvent[];
}

export interface MissingList extends List<Finding> {
  previousScanId: number;
}

// 前回のスキャンとの差分の件数（Issue #28）。比べる前回が無ければ previousScanId は 0。
export interface ScanDiff {
  previousScanId: number;
  new: number;
  missing: number;
  // 前回の検出のうち、今回の条件の外にあって比べなかったものの件数（Issue #248）。
  outOfScope: number;
}

export type DiagramOrigin = "repo" | "upload" | "iac" | "source" | "image";

// プロジェクトのシステム構成図（Issue #37）。形式は Mermaid のテキスト。
export interface Diagram {
  id: number;
  projectId: number;
  origin: DiagramOrigin;
  mermaid: string;
  // ソースからの推定で作った図なら true。不完全な可能性がある。
  inferred: boolean;
  // origin が repo のとき、図があったファイルのパス。それ以外は空文字。
  sourcePath: string;
  // 元の画像（origin が image のとき）を持っていれば true（Issue #70）。
  hasImage: boolean;
  // 画像から読み取ったときに使ったモデル。それ以外は空文字。
  model: string;
  createdAt: string;
  updatedAt: string;
}

// リポジトリにあった構成図の候補。選ぶときは key を送る（パスは送らない）。
export interface DiagramCandidate {
  key: string;
  path: string;
  index: number;
  mermaid: string;
}

// プロジェクトに登録した文書（仕様書など。Issue #60）。受け付けるのはテキスト（.md、.txt）だけ。
export interface ProjectDocument {
  id: number;
  projectId: number;
  name: string;
  format: "md" | "txt";
  // 本文。一覧には含まれず、1件を取得したときだけ入る。シークレットらしい値は伏せてある。
  body?: string;
  // シークレットらしい値を伏せた箇所があれば true。
  masked: boolean;
  // AI 解析に使う文書なら true（Issue #63）。既定は false。
  useForAI: boolean;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
}

// canceled は利用者が中止したもの（Issue #140）。
export type AnalysisStatus = "queued" | "running" | "succeeded" | "failed" | "canceled";

// 解析で AI に渡した文書の箇所（Issue #63）。本文は持たない。
export interface DocumentRef {
  documentId: number;
  name: string;
  heading: string; // 見出しが無ければ空文字
  startLine: number;
  endLine: number;
}

export interface Evidence {
  filePath: string;
  line: number;
  note: string;
}

// AI の解析結果。提案であり、検出結果の優先度やステータスは変えない。
export interface Analysis {
  id: number;
  findingId: number;
  promptVersion: number;
  provider: string;
  model: string;
  status: AnalysisStatus;
  summary: string;
  impact: string;
  remediation: string;
  falsePositiveLikelihood: "" | "low" | "medium" | "high";
  falsePositiveReason: string;
  evidence: Evidence[];
  evidenceDropped: number;
  documentRefs: DocumentRef[];
  error: string;
  inputTokens: number;
  outputTokens: number;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

// 構成図を考慮した優先度の判定（Issue #38）。提案であり、検出結果の優先度は変えない。
// 確信度は 0〜1 で、モデルがその選択肢をどれだけ強く選んだかの目安（正解率ではない）。
export interface Judgement {
  id: number;
  findingId: number;
  model: string;
  status: AnalysisStatus;
  priority: number | null; // 0〜3（P0〜P3）。成功していなければ null
  priorityConfidence: number;
  component: string; // 分からなければ空文字
  componentConfidence: number;
  exposure: "" | "external" | "internal" | "unknown";
  exposureConfidence: number;
  diagramOrigin: string;
  diagramInferred: boolean;
  error: string;
  inputTokens: number;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

export interface AnalysisCounts {
  queued: number;
  running: number;
  succeeded: number;
  failed: number;
  canceled: number;
}

export interface AISettings {
  baseUrl: string;
  model: string;
  defaultBaseUrl: string;
  // 構成図を考慮した優先度の判定に使うモデル（既定は nimble）。
  judgeModel: string;
  // 構成図の画像の読み取りに使うモデル（Issue #70。画像を読めるモデル）。
  visionModel: string;
}

// EPSS・KEV による優先度の加点の設定（Issue #52）。
export interface PrioritySettings {
  // この値以上の EPSS を持つ検出は、優先度を1段階上げる。
  epssThreshold: number;
  defaultEpssThreshold: number;
  // update-db で取得済みのデータ。取得していない項目は空文字と null。
  intel: {
    epssDate: string;
    epssFetchedAt: string | null;
    kevVersion: string;
    kevFetchedAt: string | null;
  };
}

// update-db で取得したデータ1つの状態（Issue #218）。missing は未取得、stale は取得から staleAfterDays 日を超えた。
export interface DataItem {
  fetchedAt: string | null;
  state: "missing" | "stale" | "ok";
}

// update-db で取得したデータの状態（Issue #218）。images の unknown は Docker に問い合わせられなかったこと。
export interface DataStatus {
  staleAfterDays: number;
  trivyDb: DataItem;
  epss: DataItem;
  kev: DataItem;
  images: "ok" | "missing" | "unknown";
  needsUpdate: boolean;
}

export interface Prompt {
  id: number;
  name: string;
  version: number;
  systemText: string;
  createdAt: string;
}

// PRIORITIES は優先度の値。0 が最優先（P0）で、P3 まで（Issue #50 で P1〜P4 から変更）。
export const PRIORITIES = [0, 1, 2, 3] as const;

export const PROMPT_FINDING_ANALYSIS = "finding-analysis";

export interface List<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

// ログインしている利用者（Issue #79）。
export interface Me {
  id: number;
  organizationId: number;
  username: string;
  role: "admin" | "member" | "viewer";
  disabled: boolean;
  /** true なら、パスワードを変えるまでほかの操作ができない（仮のパスワードでログインした）。 */
  mustChangePassword: boolean;
  /** 多要素認証（TOTP）を有効にしていれば true（Issue #81）。 */
  totpEnabled: boolean;
  /** まだ使える復旧コードの数。多要素認証が無効なら 0。 */
  recoveryCodesLeft: number;
  createdAt: string;
  organization: { id: number; name: string };
}

// 多要素認証の登録の画面に出す値（Issue #81）。登録を始めたときにだけ返る。
export interface TotpSetup {
  /** 認証アプリに手で入力するキー。 */
  secret: string;
  uri: string;
  /** QR コードの画像（PNG の data URI）。 */
  qr: string;
}

// 利用者（管理者が管理する。Issue #80）。
export interface User {
  id: number;
  username: string;
  role: Me["role"];
  disabled: boolean;
  mustChangePassword: boolean;
  totpEnabled: boolean;
  createdAt: string;
}

// 監査ログの1件（管理者だけが見られる。Issue #332）。
export interface AuditLog {
  id: number;
  createdAt: string;
  action: string;
  targetType: string;
  /** 対象の番号。設定など、番号を持たない対象では 0。 */
  targetId: number;
  detail: string;
  /** 操作した利用者の番号。利用者によらない操作では null。 */
  userId: number | null;
  /** 操作した利用者のメールアドレス。利用者を消したときと、userId が null のときは null。 */
  username: string | null;
}

// 監査ログの絞り込み。from と to は ISO 8601 の時刻（from 以上、to 未満）。action は操作の名前か、その先頭（"auth."）。
export interface AuditFilter {
  from?: string;
  to?: string;
  action?: string;
  userId?: number;
}

// 作った（またはパスワードを再設定した）利用者。仮のパスワードが返るのは、このときだけ。
export interface UserWithPassword extends User {
  temporaryPassword: string;
}

// CLI などから使う API トークン。値そのものは、発行したときにだけ返る（CreatedApiToken）。
export interface ApiToken {
  id: number;
  name: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
}

export interface CreatedApiToken extends ApiToken {
  token: string;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// UNAUTHORIZED_EVENT は API が 401 を返したときに window へ送るイベント。App がログインの画面に切り替える。
export const UNAUTHORIZED_EVENT = "vulnora:unauthorized";

// PASSWORD_CHANGE_EVENT は、パスワードの変更を求められている（403 password_change_required）ときに window へ送るイベント。
export const PASSWORD_CHANGE_EVENT = "vulnora:password-change-required";

function notifyUnauthorized(status: number, code?: string) {
  if (status === 401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  if (status === 403 && code === "password_change_required") window.dispatchEvent(new Event(PASSWORD_CHANGE_EVENT));
}

async function parseError(res: Response): Promise<ApiError> {
  let err: ApiError;
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } };
    err = new ApiError(res.status, body.error?.code ?? "unknown", body.error?.message ?? `エラー（${res.status}）`);
  } catch {
    err = new ApiError(res.status, "unknown", `エラー（${res.status}）`);
  }
  notifyUnauthorized(res.status, err.code);
  return err;
}

// 認証は HttpOnly Cookie のセッションで行う。セッションの値を JavaScript から扱わない。
async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

// saveResponse はレスポンスをファイルとして保存させる。ファイル名はサーバーが Content-Disposition で決めたものを使う。
async function saveResponse(res: Response, fallbackName: string): Promise<void> {
  const name = /filename="([A-Za-z0-9._-]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await res.blob());
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export type ReportFormat = "md" | "pdf";

// downloadReport はスキャンのレポート（Marp 形式の Markdown、またはそれを変換した PDF）を受け取り、ファイルとして保存させる（Issue #29、#40）。
// ファイル名はサーバーが Content-Disposition で決めたものを使う。
async function downloadReport(scanId: number, format: ReportFormat): Promise<void> {
  const res = await fetch(`/api/scans/${scanId}/report?format=${format}`, { credentials: "same-origin" });
  if (!res.ok) throw await parseError(res);
  await saveResponse(res, `vulnora-report-scan${scanId}.${format}`);
}

export type SBOMFormat = "cyclonedx" | "spdx";

// downloadSBOM は、スキャンが残した SBOM を受け取り、ファイルとして保存させる（Issue #122）。
// CycloneDX は保存してあるものをそのまま、SPDX はサーバーが変換したものを受け取る（Issue #126）。
async function downloadSBOM(scanId: number, format: SBOMFormat): Promise<void> {
  const res = await fetch(`/api/scans/${scanId}/sbom?format=${format}`, { credentials: "same-origin" });
  if (!res.ok) throw await parseError(res);
  await saveResponse(res, `vulnora-sbom-scan${scanId}.${format === "spdx" ? "spdx" : "cdx"}.json`);
}

// downloadDiagram は構成図（Mermaid のコードブロックを含む Markdown）を受け取り、ファイルとして保存させる（Issue #37）。
async function downloadDiagram(projectId: number): Promise<void> {
  const res = await fetch(`/api/projects/${projectId}/diagram/download`, { credentials: "same-origin" });
  if (!res.ok) throw await parseError(res);
  await saveResponse(res, `vulnora-diagram-p${projectId}.md`);
}

// uploadDiagram は構成図のファイル（.mmd か、Mermaid のコードブロックを含む .md）を送る（Issue #37）。
async function uploadDiagram(projectId: number, file: File): Promise<Diagram> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(`/api/projects/${projectId}/diagram/upload`, { method: "POST", credentials: "same-origin", body: form });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as Diagram;
}

// uploadDocument は文書のファイル（.md か .txt）を送る（Issue #60）。
async function uploadDocument(projectId: number, file: File): Promise<ProjectDocument> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(`/api/projects/${projectId}/documents`, { method: "POST", credentials: "same-origin", body: form });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as ProjectDocument;
}

// uploadDiagramImage は構成図の画像（PNG、JPEG）を送り、ローカルのモデルで読み取った構成図の下書きを受け取る（Issue #70）。
// 読み取りが終わるまで応答が返らない（数十秒〜数分）。signal で要求を取り消すと、サーバーも読み取りを止める（Issue #140）。
async function uploadDiagramImage(projectId: number, file: File, signal?: AbortSignal): Promise<Diagram> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(`/api/projects/${projectId}/diagram/image`, { method: "POST", credentials: "same-origin", body: form, signal });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as Diagram;
}

// getDiagram は構成図を返す。まだ無ければ null。
async function getDiagram(projectId: number): Promise<Diagram | null> {
  try {
    return await request<Diagram>("GET", `/api/projects/${projectId}/diagram`);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404 && e.code === "not_found") return null;
    throw e;
  }
}

export const api = {
  // ログイン（Issue #79）。
  authStatus: () => request<{ setupRequired: boolean }>("GET", "/api/auth/status"),
  setup: (code: string, username: string, password: string) => request<Me>("POST", "/api/auth/setup", { code, username, password }),
  // code は、多要素認証を有効にしている利用者の、認証アプリのコードか復旧コード。要らなければ空。
  login: (username: string, password: string, code = "") => request<Me>("POST", "/api/auth/login", { username, password, code }),
  // 多要素認証（Issue #81）。
  startTotp: (password: string) => request<TotpSetup>("POST", "/api/me/totp", { password }),
  confirmTotp: (code: string) => request<{ recoveryCodes: string[] }>("POST", "/api/me/totp/confirm", { code }),
  disableTotp: (password: string) => request<void>("POST", "/api/me/totp/disable", { password }),
  resetUserTotp: (id: number) => request<void>("DELETE", `/api/users/${id}/totp`),
  logout: () => request<void>("POST", "/api/auth/logout"),
  getMe: () => request<Me>("GET", "/api/me"),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<void>("PUT", "/api/me/password", { currentPassword, newPassword }),
  listTokens: () => request<List<ApiToken>>("GET", "/api/me/tokens"),
  createToken: (name: string, expiresInDays: number) => request<CreatedApiToken>("POST", "/api/me/tokens", { name, expiresInDays }),
  deleteToken: (id: number) => request<void>("DELETE", `/api/me/tokens/${id}`),
  // 利用者の管理（管理者だけ。Issue #80）。
  listUsers: () => request<List<User>>("GET", "/api/users"),
  createUser: (username: string, role: Me["role"]) => request<UserWithPassword>("POST", "/api/users", { username, role }),
  updateUser: (id: number, role: Me["role"], disabled: boolean) => request<User>("PUT", `/api/users/${id}`, { role, disabled }),
  resetUserPassword: (id: number) => request<UserWithPassword>("POST", `/api/users/${id}/password`),
  deleteUser: (id: number) => request<void>("DELETE", `/api/users/${id}`),
  // 監査ログ（管理者だけ。Issue #332）。
  listAuditLogs: (f: AuditFilter, offset: number, limit: number) =>
    request<List<AuditLog>>("GET", `/api/audit-logs${query({ ...f, offset, limit })}`),
  downloadReport,
  downloadSBOM,
  getDiagram,
  downloadDiagram,
  uploadDiagram,
  uploadDiagramImage,
  diagramImageUrl: (projectId: number, updatedAt: string) => `/api/projects/${projectId}/diagram/image?v=${encodeURIComponent(updatedAt)}`,
  listDiagramCandidates: (projectId: number) =>
    request<{ items: DiagramCandidate[] }>("GET", `/api/projects/${projectId}/diagram/candidates`),
  adoptDiagramCandidate: (projectId: number, key: string) =>
    request<Diagram>("POST", `/api/projects/${projectId}/diagram`, { source: "repo", key }),
  generateDiagram: (projectId: number) => request<Diagram>("POST", `/api/projects/${projectId}/diagram`, { source: "generate" }),
  deleteDiagram: (projectId: number) => request<void>("DELETE", `/api/projects/${projectId}/diagram`),
  uploadDocument,
  listDocuments: (projectId: number) => request<List<ProjectDocument>>("GET", `/api/projects/${projectId}/documents`),
  getDocument: (projectId: number, documentId: number) =>
    request<ProjectDocument>("GET", `/api/projects/${projectId}/documents/${documentId}`),
  setDocumentUseForAI: (projectId: number, documentId: number, useForAI: boolean) =>
    request<ProjectDocument>("PUT", `/api/projects/${projectId}/documents/${documentId}`, { useForAI }),
  deleteDocument: (projectId: number, documentId: number) => request<void>("DELETE", `/api/projects/${projectId}/documents/${documentId}`),
  listProjects: () => request<List<Project>>("GET", "/api/projects"),
  createProject: (name: string, targetDate: string) => request<Project>("POST", "/api/projects", { name, targetDate }),
  getProject: (id: number) => request<Project>("GET", `/api/projects/${id}`),
  updateProject: (id: number, name: string, targetDate: string) => request<Project>("PUT", `/api/projects/${id}`, { name, targetDate }),
  deleteProject: (id: number) => request<void>("DELETE", `/api/projects/${id}`),
  // 外部 AI への送信（Issue #6）。
  putAIPolicy: (id: number, classification: Classification, sendLevel: SendLevel) =>
    request<Project>("PUT", `/api/projects/${id}/ai-policy`, { classification, sendLevel }),
  listTransmissions: (id: number) => request<List<Transmission>>("GET", `/api/projects/${id}/ai-transmissions${query({ limit: 20 })}`),
  getExternalAISettings: () => request<ExternalAISettings>("GET", "/api/settings/ai/external"),
  putExternalAISettings: (input: ExternalAISettingsInput) => request<ExternalAISettings>("PUT", "/api/settings/ai/external", input),
  putExternalAPIKey: (provider: string, apiKey: string) =>
    request<ExternalAISettings>("PUT", "/api/settings/ai/external/api-key", { provider, apiKey }),
  deleteExternalAPIKey: (provider: string) => request<void>("DELETE", `/api/settings/ai/external/api-key/${encodeURIComponent(provider)}`),
  createExternalPreview: (findingId: number) => request<ExternalPreview>("POST", `/api/findings/${findingId}/external-previews`),
  // apiKey は、API キーを保存していないときだけ渡す（サーバーは保存しない）。
  confirmExternalPreview: (findingId: number, transmissionId: number, apiKey?: string) =>
    request<Analysis>("POST", `/api/findings/${findingId}/external-previews/${transmissionId}/confirm`, apiKey ? { apiKey } : undefined),
  listUploads: (id: number) => request<List<Upload>>("GET", `/api/projects/${id}/uploads`),
  deleteUpload: (projectId: number, uploadId: number) => request<void>("DELETE", `/api/projects/${projectId}/uploads/${uploadId}`),
  listScans: (id: number) => request<List<ScanRun>>("GET", `/api/projects/${id}/scans`),
  startScan: (id: number) => request<ScanRun>("POST", `/api/projects/${id}/scans`),
  // コードを読み直さず、最も新しいスキャンの SBOM と脆弱性 DB の照合だけをやり直す（Issue #76）。
  recheck: (id: number) => request<ScanRun>("POST", `/api/projects/${id}/recheck`),
  // 失敗したツールだけを、同じスキャンの中でやり直す（Issue #54）。成功したツールの結果は変わらない。
  retryScan: (scanId: number) => request<ScanRun>("POST", `/api/scans/${scanId}/retry`),
  getScan: (id: number) => request<ScanRun>("GET", `/api/scans/${id}`),
  getScanScope: (id: number) => request<ScanScope>("GET", `/api/projects/${id}/scan-scope`),
  putScanScope: (id: number, scope: ScanScope) => request<ScanScope>("PUT", `/api/projects/${id}/scan-scope`, scope),
  listFindings: (
    scanId: number,
    // category、priority、status は、カンマ区切りで複数の値を渡せる（Issue #116）。空なら絞り込まない。
    p: { category?: string; priority?: string; status?: string; change?: "new" | ""; offset: number; limit: number },
  ) => request<List<Finding>>("GET", `/api/scans/${scanId}/findings${query(p)}`),
  listMissing: (scanId: number, p: { offset: number; limit: number }) =>
    request<MissingList>("GET", `/api/scans/${scanId}/missing${query(p)}`),
  getDiff: (scanId: number) => request<ScanDiff>("GET", `/api/scans/${scanId}/diff`),
  getTrack: (findingId: number) => request<TrackDetail>("GET", `/api/findings/${findingId}/track`),
  putTrack: (findingId: number, input: TrackInput) => request<TrackDetail>("PUT", `/api/findings/${findingId}/track`, input),

  listAnalyses: (findingId: number) => request<List<Analysis>>("GET", `/api/findings/${findingId}/analyses${query({ limit: 5 })}`),
  analyzeFinding: (findingId: number) => request<Analysis>("POST", `/api/findings/${findingId}/analyses`),
  analyzeScan: (scanId: number, maxPriority: number) =>
    request<{ queued: number; limit: number }>("POST", `/api/scans/${scanId}/analyses`, { maxPriority }),
  countAnalyses: (scanId: number) => request<AnalysisCounts>("GET", `/api/scans/${scanId}/analyses/counts`),
  // 待機中・実行中の解析を中止する（Issue #140）。中止した件数を返す。
  cancelFindingAnalyses: (findingId: number) => request<{ canceled: number }>("POST", `/api/findings/${findingId}/analyses/cancel`),
  cancelScanAnalyses: (scanId: number) => request<{ canceled: number }>("POST", `/api/scans/${scanId}/analyses/cancel`),
  getPrioritySettings: () => request<PrioritySettings>("GET", "/api/settings/priority"),
  putPrioritySettings: (epssThreshold: number) => request<PrioritySettings>("PUT", "/api/settings/priority", { epssThreshold }),
  getDataStatus: () => request<DataStatus>("GET", "/api/data-status"),
  getAISettings: () => request<AISettings>("GET", "/api/settings/ai"),
  putAISettings: (baseUrl: string, model: string, judgeModel: string, visionModel: string) =>
    request<AISettings>("PUT", "/api/settings/ai", { baseUrl, model, judgeModel, visionModel }),
  listJudgements: (findingId: number) => request<List<Judgement>>("GET", `/api/findings/${findingId}/judgements${query({ limit: 5 })}`),
  judgeFinding: (findingId: number) => request<Judgement>("POST", `/api/findings/${findingId}/judgements`),
  judgeScan: (scanId: number, maxPriority: number) =>
    request<{ queued: number; limit: number }>("POST", `/api/scans/${scanId}/judgements`, { maxPriority }),
  countJudgements: (scanId: number) => request<AnalysisCounts>("GET", `/api/scans/${scanId}/judgements/counts`),
  cancelFindingJudgements: (findingId: number) => request<{ canceled: number }>("POST", `/api/findings/${findingId}/judgements/cancel`),
  cancelScanJudgements: (scanId: number) => request<{ canceled: number }>("POST", `/api/scans/${scanId}/judgements/cancel`),
  listAIModels: (baseUrl: string) => request<{ models: string[] }>("GET", `/api/settings/ai/models${query({ baseUrl })}`),
  listPromptVersions: (name: string) => request<List<Prompt>>("GET", `/api/prompts/${name}${query({ limit: 50 })}`),
  createPromptVersion: (name: string, systemText: string) => request<Prompt>("POST", `/api/prompts/${name}`, { systemText }),

  // 進み具合を出すため XMLHttpRequest を使う。fetch はアップロードの進み具合を取れない。
  // replace が true のときは、取り込みに成功してから古い版を削除する（Issue #42）。
  upload(projectId: number, file: File, replace: boolean, onProgress: (ratio: number) => void): Promise<Upload> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/api/projects/${projectId}/uploads${replace ? "?replace=true" : ""}`);
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onProgress(e.loaded / e.total);
      };
      xhr.onload = () => {
        let body: unknown;
        try {
          body = JSON.parse(xhr.responseText);
        } catch {
          body = undefined;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(body as Upload);
        } else {
          const err = (body as { error?: { code?: string; message?: string } } | undefined)?.error;
          notifyUnauthorized(xhr.status, err?.code);
          reject(new ApiError(xhr.status, err?.code ?? "unknown", err?.message ?? `エラー（${xhr.status}）`));
        }
      };
      xhr.onerror = () => reject(new ApiError(0, "network", "通信に失敗しました"));
      const form = new FormData();
      form.append("file", file);
      xhr.send(form);
    });
  },
};
