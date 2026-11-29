import { useCallback, useEffect, useState } from "react";
import { AIAnalysisPanel, AIBatchBar, analysisStatusLabel } from "./AIAnalysis";
import {
  PRIORITIES,
  api,
  type AnalysisStatus,
  type Category,
  type Finding,
  type ReportFormat,
  type SBOMFormat,
  type ScanDiff,
  type ScanRun,
  type Track,
  type TrackStatus,
} from "./api";
import { ErrorBox, Loading, When, errorMessage, useRole } from "./common";
import { categoryGuide, categoryLabel, formatPercent, severityLabel, statusLabel, toggle, trackStatusLabel } from "./format";
import { IconDownload } from "./icons";
import { JudgementBatchBar, JudgementPanel } from "./Judgement";
import { PriorityTiles } from "./Priority";
import { ScopeFacts, readScope } from "./ScanScope";
import { FLAG_EXPORTED, FLAG_VIEWED_FINDINGS, writeFlag } from "./prefs";
import { TourButton, useTour, type TourStep } from "./Tour";
import { MissingFindings, TrackPanel, TrackStatusBadge } from "./Tracking";

const PAGE = 100;

// 検出結果の画面のツアー（Issue #209）。画面に無い部品（失敗したスキャンの出力など）は飛ばす。
const TOUR: TourStep[] = [
  { target: "priorities", title: "優先度ごとの件数", body: "P0 がいちばん急ぎです。押すと、その優先度だけに絞り込みます。" },
  {
    target: "filters",
    title: "絞り込み",
    body: "種別（SAST・SCA・IaC・Secrets）、優先度、対応状況、前回から新しく出たものだけ、で絞り込めます。",
  },
  {
    target: "legend",
    title: "優先度の決め方",
    body: "重大度をもとに、悪用が確認された脆弱性（KEV）や悪用される見込み（EPSS）で上げています。",
  },
  {
    target: "list",
    title: "検出の一覧",
    body: "行を押すと詳細が開きます。詳細の「対応状況」で、対応中・修正済み・例外などを記録できます。再スキャンしても引き継ぎます。",
  },
  { target: "export", title: "レポートを出す", body: "Markdown（Marp のスライド）か PDF で保存します。SBOM も出せます。" },
];

// 検出結果を優先度の高い順に表示する（要件定義書 v3 の MVP「スキャン結果の優先度表示画面」）。
// 優先度は利用者が上書きしたものがあればそれを使う（Issue #15）。
// コード断片やツール出力は HTML として描画せず、すべてテキストとして表示する。
export function Findings({ scanId }: { scanId: number }) {
  const { me, canEdit } = useRole();
  const [scan, setScan] = useState<ScanRun | null>(null);
  const [items, setItems] = useState<Finding[] | null>(null);
  const tour = useTour("findings", TOUR, "検出結果のツアー", scan !== null && items !== null);
  // はじめてのチェックリストの「結果を確かめる」を済みにする（Onboarding.tsx）。
  useEffect(() => {
    if (me && scan) writeFlag(me.id, FLAG_VIEWED_FINDINGS, true);
  }, [me, scan]);
  const [total, setTotal] = useState(0);
  // 絞り込みは、項目ごとに複数の値を選べる（同じ項目の中は OR、項目の間は AND。Issue #116）。
  const [categories, setCategories] = useState<Category[]>([]);
  const [priorities, setPriorities] = useState<number[]>([]);
  const [statuses, setStatuses] = useState<TrackStatus[]>([]);
  const [change, setChange] = useState<"new" | "">("");
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const reload = useCallback(() => setReloadKey((k) => k + 1), []);

  // AI 解析の状態が変わったら、一覧の表示だけを更新する。
  const onAIStatus = useCallback((id: number, st: AnalysisStatus) => {
    setItems((prev) => prev?.map((f) => (f.id === id && f.aiStatus !== st ? { ...f, aiStatus: st } : f)) ?? prev);
  }, []);

  // ステータスなどを保存したら、同じ管理情報を持つ行の表示をまとめて更新する。並び順と件数は取り直して合わせる。
  const onTrackSaved = useCallback(
    (_id: number, t: Track) => {
      const apply = (f: Finding): Finding =>
        f.track?.id === t.id ? { ...f, track: t, effectivePriority: t.priorityOverride ?? f.priority } : f;
      setItems((prev) => prev?.map(apply) ?? prev);
      setSelected((prev) => (prev ? apply(prev) : prev));
      reload();
      api
        .getScan(scanId)
        .then(setScan)
        .catch(() => undefined);
    },
    [reload, scanId],
  );

  useEffect(() => {
    api
      .getScan(scanId)
      .then(setScan)
      .catch((e) => setError(errorMessage(e)));
  }, [scanId]);

  useEffect(() => {
    api
      .getDiff(scanId)
      .then(setDiff)
      .catch((e) => setError(errorMessage(e)));
  }, [scanId]);

  // 取り直しの間は前の一覧を表示したままにする（一括解析の進み具合で取り直すときにちらつかないように）。
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey は、親が読み直しを頼むための値（値そのものは使わない）
  useEffect(() => {
    api
      .listFindings(scanId, {
        category: categories.join(","),
        priority: priorities.join(","),
        status: statuses.join(","),
        change,
        offset,
        limit: PAGE,
      })
      .then((l) => {
        setItems(l.items);
        setTotal(l.total);
      })
      .catch((e) => setError(errorMessage(e)));
  }, [scanId, categories, priorities, statuses, change, offset, reloadKey]);

  // いくつの項目で絞り込んでいるか。優先度のタイルを押したときも、優先度の絞り込みとして数える（Issue #112）。
  const activeFilters = [categories.length > 0, priorities.length > 0, statuses.length > 0, change !== ""].filter(Boolean).length;

  // clearFilters は、絞り込みをすべて外し、1ページ目に戻す。
  function clearFilters() {
    setCategories([]);
    setPriorities([]);
    setStatuses([]);
    setChange("");
    setOffset(0);
  }

  // filterBy は、絞り込みを変えて1ページ目に戻す関数を返す。
  function filterBy<T>(set: (v: T[]) => void) {
    return (v: T[]) => {
      set(v);
      setOffset(0);
    };
  }

  const failedTools = scan?.tasks.filter((t) => t.status === "failed") ?? [];
  const finishedAt = scan?.finishedAt ?? null;

  return (
    <section>
      <p className="breadcrumb">
        <a href="#/">プロジェクト</a> / {scan && <a href={`#/projects/${scan.projectId}`}>スキャン履歴</a>} / スキャン #{scanId}
      </p>
      <div className="page-head">
        <div>
          <p className="eyebrow">Scan #{scanId}</p>
          <h1>検出結果</h1>
          <TourButton onClick={tour.start} />
          {scan && (
            <p className="lead">
              <span className={`status status-${scan.status}`}>{statusLabel[scan.status]}</span> <When iso={scan.finishedAt} withAbsolute />{" "}
              ・ 全 {scan.counts.total.toLocaleString()}件
            </p>
          )}
        </div>
        {scan && (scan.status === "succeeded" || scan.status === "partial") && (
          <ReportExport
            scanId={scanId}
            hasSbom={scan.hasSbom}
            onError={setError}
            onExported={() => me && writeFlag(me.id, FLAG_EXPORTED, true)}
          />
        )}
      </div>
      {scan && <PriorityTiles counts={scan.counts} selected={priorities} onSelect={filterBy(setPriorities)} />}
      <div className="notes">
        {scan && <IntelNote scan={scan} />}
        {diff && diff.previousScanId !== 0 && (
          <p className="note">
            前回のスキャン（
            <a href={`#/scans/${diff.previousScanId}`}>#{diff.previousScanId}</a>）と比べて: 新規 {diff.new.toLocaleString()}件 ・
            今回は検出されなかったもの {diff.missing.toLocaleString()}件（一覧の下）
            {diff.outOfScope > 0 && (
              <> ・ 今回の条件の外にあるため比べなかったもの {diff.outOfScope.toLocaleString()}件（解消したとは限りません）</>
            )}
          </p>
        )}
        {scan?.scope && <ScanScopeNote raw={scan.scope} />}
        {failedTools.length > 0 && (
          <p className="warn-box" role="status">
            失敗したツールがあります（{failedTools.map((t) => t.tool).join("、")}）。そのツールの検出結果は含まれていません。
          </p>
        )}
      </div>
      <ErrorBox error={error} />

      <div className="filters" data-tour="filters">
        <ToggleGroup
          label="種別"
          options={(Object.keys(categoryLabel) as Category[]).map((c) => ({ value: c, label: categoryLabel[c] }))}
          selected={categories}
          onChange={filterBy(setCategories)}
        />
        <ToggleGroup
          label="優先度"
          options={PRIORITIES.map((p) => ({ value: p as number, label: `P${p}` }))}
          selected={priorities}
          onChange={filterBy(setPriorities)}
        />
        <ToggleGroup
          label="対応状況"
          options={(Object.keys(trackStatusLabel) as TrackStatus[]).map((st) => ({ value: st, label: trackStatusLabel[st] }))}
          selected={statuses}
          onChange={filterBy(setStatuses)}
        />
        {diff && diff.previousScanId !== 0 && (
          <ToggleGroup
            label="前回から"
            options={[{ value: "new" as const, label: "新規だけ" }]}
            selected={change === "" ? [] : [change]}
            onChange={(v) => {
              setChange(v[0] ?? "");
              setOffset(0);
            }}
          />
        )}
        <span className="filter-count">
          <strong>{total.toLocaleString()}</strong>件
        </span>
        <button
          type="button"
          className="clear-filters"
          onClick={clearFilters}
          disabled={activeFilters === 0}
          title={activeFilters === 0 ? "絞り込んでいません" : "種別、優先度、対応状況、前回からの絞り込みをすべて外します"}
        >
          絞り込みを解除
          {activeFilters > 0 && <span className="filter-badge">{activeFilters}</span>}
        </button>
      </div>
      {canEdit && scan && scan.status !== "failed" && scan.status !== "queued" && scan.status !== "running" && (
        <>
          <AIBatchBar scanId={scanId} onProgress={reload} />
          <JudgementBatchBar scanId={scanId} onProgress={reload} />
        </>
      )}

      <details className="legend" data-tour="legend">
        <summary>優先度の決め方</summary>
        <ul>
          <li>P0: 重大度 Critical、または Secrets の検出（漏洩した認証情報は重大度によらず無効化を急ぐ）</li>
          <li>P1: High</li>
          <li>P2: Medium</li>
          <li>P3: Low、Info、Unknown</li>
          <li>
            CVE のある検出は、悪用の状況で上がります
            <ul>
              <li>KEV（悪用が確認された脆弱性の一覧）に載っていれば、重大度によらず P0</li>
              <li>EPSS（30日以内に悪用される確率）が閾値以上なら、1段階上がる</li>
              <li>スキャンの時点のデータで決め、あとから変わらない</li>
            </ul>
          </li>
          <li>詳細の「対応状況」で優先度を変えた検出は、変えた後の優先度で並び、絞り込まれます（＊印）</li>
        </ul>
      </details>

      <details className="legend">
        <summary>種別の見方</summary>
        <ul>
          {categoryGuide.map((g) => (
            <li key={g.category}>
              <strong>{g.name}</strong>（{g.tool}）: {g.finds}
              <ul>
                <li>まずすること: {g.firstStep}</li>
                <li>注意: {g.caution}</li>
              </ul>
            </li>
          ))}
        </ul>
      </details>

      <div className="findings-layout">
        <div>
          {items === null && !error && <Loading />}
          {items?.length === 0 && <p className="muted">該当する検出はありません。</p>}
          {items && items.length > 0 && (
            <div className="table-wrap" data-tour="list">
              <table className="table findings">
                <thead>
                  <tr>
                    <th>優先度</th>
                    <th>対応状況</th>
                    <th>重大度</th>
                    <th>種別</th>
                    <th>内容</th>
                    <th>場所</th>
                    <th>AI</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((f) => (
                    <tr
                      key={f.id}
                      className={`prio-row-${f.effectivePriority}${selected?.id === f.id ? " selected" : ""}`}
                      onClick={() => setSelected(f)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(f);
                        }
                      }}
                      aria-selected={selected?.id === f.id}
                    >
                      <td>
                        <PriorityBadge f={f} /> <SuggestedPriority f={f} />
                      </td>
                      <td>
                        <TrackStatusBadge track={f.track} scanFinishedAt={finishedAt} />
                      </td>
                      <td>
                        <span className={`sev sev-${f.severity}`}>{severityLabel[f.severity] ?? f.severity}</span>
                      </td>
                      <td>{categoryLabel[f.category]}</td>
                      <td className="title-cell">
                        {f.isNew && (
                          <span className="new-badge" title="前回のスキャンに無かった検出">
                            新規
                          </span>
                        )}
                        <IntelBadges f={f} />
                        {f.title}
                      </td>
                      <td className="path-cell">
                        <code>{findingLocation(f)}</code>
                      </td>
                      <td>{f.aiStatus && <span className={`ai-status ai-${f.aiStatus}`}>{analysisStatusLabel[f.aiStatus]}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {total > PAGE && (
            <div className="pager">
              <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                前へ
              </button>
              <span className="muted">
                {offset + 1}–{Math.min(offset + PAGE, total)} / {total}
              </span>
              <button type="button" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
                次へ
              </button>
            </div>
          )}

          <MissingFindings scanId={scanId} reloadKey={reloadKey} onSelect={setSelected} />
        </div>
        {selected && (
          <FindingDetail
            key={selected.id}
            finding={selected}
            scanFinishedAt={selected.scanRunId === scanId ? finishedAt : null}
            onClose={() => setSelected(null)}
            onAIStatus={onAIStatus}
            onTrackSaved={onTrackSaved}
            onJudged={reload}
          />
        )}
      </div>
      {tour.node}
    </section>
  );
}

// ToggleGroup は、絞り込みの1項目。押すたびに値を選択に加える・外す。何も選ばなければ絞り込まない。
function ToggleGroup<T extends string | number>({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: { value: T; label: string }[];
  selected: T[];
  onChange: (v: T[]) => void;
}) {
  const order = options.map((o) => o.value);
  return (
    // biome-ignore lint/a11y/useSemanticElements: fieldset は横並びのレイアウトが崩れるため、role で項目のまとまりを示す
    <div className="filter-group" role="group" aria-label={label}>
      <span className="filter-label">{label}</span>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          className="filter-chip"
          aria-pressed={selected.includes(o.value)}
          onClick={() => onChange(toggle(selected, o.value, order))}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

type ExportFormat = ReportFormat | SBOMFormat;

const exportFormats: Record<ExportFormat, { label: string; hint: string; action: string; busy: string }> = {
  md: {
    label: "Markdown",
    hint: "Marp 形式の Markdown。VS Code の Marp 拡張などでスライドとして表示できます",
    action: "レポートを出力",
    busy: "出力中…",
  },
  pdf: {
    label: "PDF",
    hint: "Markdown のレポートをスライドの PDF に変換します。数秒から数十秒かかります",
    action: "レポートを出力",
    busy: "変換中…",
  },
  cyclonedx: {
    label: "SBOM（CycloneDX）",
    hint: "スキャンのときに作った依存ライブラリの一覧（CycloneDX の JSON）を、そのまま保存します",
    action: "SBOM を出力",
    busy: "出力中…",
  },
  spdx: {
    label: "SBOM（SPDX）",
    hint: "スキャンのときに作った依存ライブラリの一覧を、SPDX の JSON に変換して保存します。数秒かかります",
    action: "SBOM を出力",
    busy: "変換中…",
  },
};

const isSBOM = (f: ExportFormat): f is SBOMFormat => f === "cyclonedx" || f === "spdx";

// ReportExport は、形式を選んでレポートを出力する（Issue #120）。出力中は形式もボタンも変えられない。
// SBOM を残してあるスキャンでは、SBOM も選べる（CycloneDX は Issue #122、SPDX は Issue #126）。
function ReportExport({
  scanId,
  hasSbom,
  onError,
  onExported,
}: {
  scanId: number;
  hasSbom: boolean;
  onError: (e: string | null) => void;
  onExported: () => void;
}) {
  const [format, setFormat] = useState<ExportFormat>("md");
  const [exporting, setExporting] = useState(false);
  const formats = (Object.keys(exportFormats) as ExportFormat[]).filter((f) => !isSBOM(f) || hasSbom);

  async function onExport() {
    setExporting(true);
    onError(null);
    try {
      if (isSBOM(format)) {
        await api.downloadSBOM(scanId, format);
      } else {
        await api.downloadReport(scanId, format);
      }
      onExported();
    } catch (e) {
      onError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="report-actions" data-tour="export">
      <select
        aria-label="出力の形式"
        value={format}
        onChange={(e) => setFormat(e.target.value as ExportFormat)}
        disabled={exporting}
        title={exportFormats[format].hint}
      >
        {formats.map((f) => (
          <option key={f} value={f}>
            {exportFormats[f].label}
          </option>
        ))}
      </select>
      <button type="button" onClick={() => void onExport()} disabled={exporting} title={exportFormats[format].hint}>
        <IconDownload />
        {exporting ? exportFormats[format].busy : exportFormats[format].action}
      </button>
    </div>
  );
}

// PriorityBadge は上書き後の優先度を表示する。上書きしていれば＊を付け、ツールの判定を title に出す。
function PriorityBadge({ f }: { f: Finding }) {
  const overridden = f.effectivePriority !== f.priority;
  return (
    <span className={`prio prio-${f.effectivePriority}`} title={overridden ? `ツールの判定は P${f.priority}` : undefined}>
      P{f.effectivePriority}
      {overridden && "＊"}
    </span>
  );
}

// SuggestedPriority は、構成図を考慮した判定（Issue #38）の提案が、いまの優先度と違うときにだけ表示する。
function SuggestedPriority({ f }: { f: Finding }) {
  // P0 は 0 なので、提案の有無は null で判定する（Issue #50）
  if (f.suggestedPriority === null || f.suggestedPriority === f.effectivePriority) return null;
  return (
    <span className="suggested small" title="構成図を考慮した判定の提案。優先度は変わっていません">
      提案 P{f.suggestedPriority}
    </span>
  );
}

const boostLabel: Record<"kev" | "epss", string> = {
  kev: "KEV に載っているため、重大度によらず P0 にしました",
  epss: "EPSS が閾値以上のため、1段階上げました",
};

// IntelBadges は一覧の印。KEV に載っている検出と、EPSS で優先度が上がった検出に付ける。
function IntelBadges({ f }: { f: Finding }) {
  return (
    <>
      {f.kev && (
        <span className="kev-badge" title="実際の悪用が確認されています（CISA の KEV に掲載）">
          KEV
        </span>
      )}
      {f.priorityBoost === "epss" && f.epss !== null && (
        <span className="epss-badge" title="30日以内に悪用される確率の予測（EPSS）が閾値以上のため、優先度を1段階上げました">
          EPSS {formatPercent(f.epss)}
        </span>
      )}
    </>
  );
}

// IntelNote は、このスキャンで使った EPSS・KEV のデータを示す。取得していなければ、加点していないことと取得の方法を案内する。
function IntelNote({ scan }: { scan: ScanRun }) {
  if (scan.status === "queued" || scan.status === "running") return null;
  if (!scan.epssDate && !scan.kevVersion) {
    return (
      <p className="muted small">
        このスキャンでは EPSS・KEV による加点をしていません（データが未取得でした）。<code>update-db</code>{" "}
        を実行すると、次のスキャンから加点します。
      </p>
    );
  }
  const parts: string[] = [];
  if (scan.kevVersion) parts.push(`KEV 版 ${scan.kevVersion}`);
  if (scan.epssDate) parts.push(`EPSS ${scan.epssDate} 時点${scan.epssThreshold !== null ? `、閾値 ${scan.epssThreshold}` : ""}`);
  return <p className="muted small">EPSS・KEV で加点済み（{parts.join(" / ")}）</p>;
}

function findingLocation(f: Finding): string {
  if (!f.filePath) return "—";
  return f.startLine ? `${f.filePath}:${f.startLine}` : f.filePath;
}

function FindingDetail({
  finding: f,
  scanFinishedAt,
  onClose,
  onAIStatus,
  onTrackSaved,
  onJudged,
}: {
  finding: Finding;
  scanFinishedAt: string | null;
  onClose: () => void;
  onAIStatus: (id: number, s: AnalysisStatus) => void;
  onTrackSaved: (id: number, t: Track) => void;
  onJudged: () => void;
}) {
  const onChange = useCallback((s: AnalysisStatus) => onAIStatus(f.id, s), [f.id, onAIStatus]);
  return (
    <aside className={`detail detail-p${f.effectivePriority}`} aria-label="検出の詳細">
      <div className="detail-head">
        <PriorityBadge f={f} />
        <button type="button" className="link" onClick={onClose} aria-label="詳細を閉じる">
          閉じる
        </button>
      </div>
      <h2>{f.title}</h2>
      <p className="detail-sub">
        <span className="pill">{categoryLabel[f.category]}</span>
        <span className={`sev sev-${f.severity}`}>{severityLabel[f.severity] ?? f.severity}</span>
        {f.kev && <span className="kev-badge">KEV</span>}
      </p>
      <dl>
        <dt>重大度</dt>
        <dd>{severityLabel[f.severity] ?? f.severity}</dd>
        {f.effectivePriority !== f.priority && (
          <>
            <dt>ツールの判定</dt>
            <dd>P{f.priority}</dd>
          </>
        )}
        <dt>種別 / ツール</dt>
        <dd>
          {categoryLabel[f.category]} / {f.tool}
        </dd>
        <dt>ルール</dt>
        <dd>
          <code>{f.ruleId}</code>
        </dd>
        <dt>場所</dt>
        <dd>
          <code>{findingLocation(f)}</code>
          {f.endLine && f.startLine && f.endLine !== f.startLine && <span className="muted">（〜{f.endLine}行）</span>}
        </dd>
        {f.packageName && (
          <>
            <dt>パッケージ</dt>
            <dd>
              {f.packageName} {f.installedVersion}
            </dd>
            <dt>修正版</dt>
            <dd>{f.fixedVersion || "なし（修正版が未公開）"}</dd>
          </>
        )}
        {f.cveId && (
          <>
            <dt>脆弱性 ID</dt>
            <dd>{f.cveId}</dd>
          </>
        )}
        {f.kev && (
          <>
            <dt>KEV</dt>
            <dd>
              <span className="kev-badge">KEV</span>実際の悪用が確認されています（CISA の一覧に掲載）
            </dd>
          </>
        )}
        {f.epss !== null && (
          <>
            <dt>EPSS</dt>
            <dd>
              {formatPercent(f.epss)} <span className="muted small">（30日以内に悪用される確率の予測）</span>
            </dd>
          </>
        )}
        {f.priorityBoost && (
          <>
            <dt>優先度の加点</dt>
            <dd>{boostLabel[f.priorityBoost]}</dd>
          </>
        )}
        <dt>説明</dt>
        <dd className="message">{f.message || "—"}</dd>
        {f.referenceUrl && (
          <>
            <dt>参考</dt>
            <dd>
              <a href={f.referenceUrl} target="_blank" rel="noopener noreferrer">
                {f.referenceUrl}
              </a>
            </dd>
          </>
        )}
      </dl>
      {/* 改善方法を探すときに最初に見るため、検出の情報のすぐ下に置く（Issue #118） */}
      <AIAnalysisPanel findingId={f.id} onChange={onChange} />
      <TrackPanel finding={f} scanFinishedAt={scanFinishedAt} onSaved={onTrackSaved} />
      <JudgementPanel findingId={f.id} currentPriority={f.effectivePriority} onDone={onJudged} />
    </aside>
  );
}

// ScanScopeNote は、このスキャンで使った条件（Issue #248）を、省かずに出す。
function ScanScopeNote({ raw }: { raw: unknown }) {
  const sc = readScope(raw);
  return (
    <div className="note scope-note">
      <p>このスキャンは、スキャンの条件で対象を絞っています。条件の外のファイルとツールの検出は含まれていません。</p>
      {sc ? <ScopeFacts scope={sc} /> : <p>このスキャンで使った条件の記録を読めません。</p>}
    </div>
  );
}
