import { useCallback, useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { api, type Category, type Project, type ScanRun, type ScanScope, type Upload } from "./api";
import { AIPolicySection } from "./AIPolicy";
import { ErrorBox, Loading, TargetDay, TargetHelp, When, errorMessage, useRole } from "./common";
import { StaleDataWarning } from "./DataStatus";
import { DiagramSection } from "./Diagram";
import { DocumentSection } from "./Documents";
import { categoryGuide, categoryLabel, formatBytes, isActive, statusLabel } from "./format";
import { IconAlert, IconArrow, IconHistory, IconUpload } from "./icons";
import { PriorityBar } from "./Priority";
import { ScopeSection, isDefaultScope, readScope, scopeLine } from "./ScanScope";
import { Toc, jumpTo } from "./Toc";
import { UploadCommands } from "./UploadCommands";
import { TourButton, useTour, type TourStep } from "./Tour";

// 要件定義書 v3「アップロードの制限」で許可された拡張子。最終的な検証はバックエンドが行う。
const ACCEPT = ".zip,.tar.gz,.gz,.txt,.json,.yaml,.yml,.md,.py,.js,.go,.java,.c,.cpp,.cs,.sh,.dockerfile,.tf,.tfvars,.sql,.env";
const MAX_BYTES = 2 * 1024 ** 3;

// スキャン履歴の表示と保存の件数（Issue #115。2026-11-13 に利用者と合意）。保存の件数はバックエンドの store.ScanRetention と同じ。
const SCANS_SHOWN = 5;
const SCANS_KEPT = 20;

// プロジェクト詳細のツアー（Issue #209）。画面に無い部品（閲覧者のスキャンボタンなど）は飛ばす。
const TOUR: TourStep[] = [
  {
    target: "engines",
    title: "4つのスキャン",
    body: "コード（SAST）、依存ライブラリ（SCA）、IaC、シークレットを、ネットワークを切ったコンテナで調べます。対象のコードは実行しません。",
  },
  {
    target: "upload",
    title: "コードを取り込む",
    body: ".zip / .tar.gz を選ぶか、「コマンドで取り込む」のコマンドで手元のフォルダを送ります。直した版を上げ直すときは「古い版を置き換える」のままにします。",
  },
  { target: "scan", title: "スキャンする", body: "取り込んだあとに押します。数十秒〜数分かかります。終わるとスキャン履歴に出ます。" },
  {
    target: "history",
    title: "スキャン履歴",
    body: "スキャンを押すと検出結果を開きます。失敗したツールだけの再実行や、脆弱性 DB との照合し直しもここから行います。",
  },
  { target: "toc", title: "目次", body: "システム構成図、文書、外部 AI への送信の設定など、このページのほかの項目へ移れます。" },
];

export function ProjectDetail({ projectId }: { projectId: number }) {
  const { canEdit, isAdmin } = useRole();
  const [project, setProject] = useState<Project | null>(null);
  const [uploads, setUploads] = useState<Upload[]>([]);
  // 一覧は1ページ分しか取らないので、件数は total で数える（Issue #247）。
  const [uploadTotal, setUploadTotal] = useState(0);
  const [scans, setScans] = useState<ScanRun[]>([]);
  // スキャンの条件（Issue #248）。
  const [scope, setScope] = useState<ScanScope | null>(null);
  const [scopeError, setScopeError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [starting, setStarting] = useState(false);
  // 古い版の消し忘れで検出が2重にならないよう、既定で置き換える（Issue #42）。
  const [replace, setReplace] = useState(true);
  const tour = useTour("project", TOUR, "プロジェクト詳細のツアー", project !== null);
  // スキャン履歴は新しい SCANS_SHOWN 件だけを出し、残りは「さらに表示」で開く（Issue #115）。
  const [showAllScans, setShowAllScans] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const [p, u, s] = await Promise.all([api.getProject(projectId), api.listUploads(projectId), api.listScans(projectId)]);
      setProject(p);
      setUploads(u.items);
      setUploadTotal(u.total);
      setScans(s.items);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  // スキャンの条件は別に読む。読めなくても、画面のほかの部分は出し、条件は書き直せるようにする。
  useEffect(() => {
    api
      .getScanScope(projectId)
      .then((v) => {
        const sc = readScope(v);
        setScope(sc);
        setScopeError(sc ? null : "保存してあるスキャンの条件を読めません。条件を保存し直してください");
      })
      .catch((e) => {
        setScope(null);
        setScopeError(errorMessage(e));
      });
  }, [projectId]);

  const active = scans.some((s) => isActive(s.status));
  // 最も新しい終わったスキャンが SBOM を残していれば、照合だけをやり直せる（Issue #76）。
  const latestDone = scans.find((s) => s.status === "succeeded" || s.status === "partial");
  const canRecheck = latestDone?.hasSbom === true;
  // アップロードの最中。
  const ingesting = progress !== null;
  // 目次。危険な操作は管理者にだけ出す。
  const tocEntries = useMemo(
    () => [
      { id: "project-scans", label: "スキャン履歴" },
      { id: "project-uploads", label: "アップロード" },
      { id: "project-scope", label: "スキャンの条件" },
      { id: "project-diagram", label: "システム構成図" },
      { id: "project-documents", label: "文書" },
      { id: "project-ai", label: "外部 AI への送信" },
      ...(isAdmin ? [{ id: "project-danger", label: "危険な操作" }] : []),
    ],
    [isAdmin],
  );

  // 実行中のスキャンがある間は状態を取り直す。
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => {
      api
        .listScans(projectId)
        .then((s) => setScans(s.items))
        .catch((e) => setError(errorMessage(e)));
    }, 3000);
    return () => clearInterval(t);
  }, [active, projectId]);

  async function onUpload(file: File) {
    setError(null);
    if (file.size > MAX_BYTES) {
      setError("ファイルサイズが上限（2GB）を超えています");
      return;
    }
    const doReplace = replace && uploads.length > 0;
    if (doReplace) {
      const ok = confirm(
        `いまあるアップロード ${uploads.length} 件を、${file.name} で置き換えます。
取り込みに成功したら、古い版の元のファイルと展開したソースを削除し、元に戻せません。過去のスキャンの検出結果は残ります。`,
      );
      if (!ok) {
        if (fileRef.current) fileRef.current.value = "";
        return;
      }
    }
    setProgress(0);
    try {
      await api.upload(projectId, file, doReplace, setProgress);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      // 失敗しても新しい版は取り込まれていることがあるので、一覧は必ず取り直す。
      await load();
      setProgress(null);
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  async function onScan() {
    setError(null);
    setStarting(true);
    try {
      await api.startScan(projectId);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setStarting(false);
    }
  }

  // コードを読み直さず、SBOM と脆弱性 DB の照合だけをやり直す（Issue #76）。
  async function onRecheck() {
    setError(null);
    setStarting(true);
    try {
      await api.recheck(projectId);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setStarting(false);
    }
  }

  // 失敗したツールだけをやり直す（Issue #54）。ソースが変わっていると断られ、理由がエラーとして出る。
  async function onRetry(scanId: number) {
    setError(null);
    setStarting(true);
    try {
      await api.retryScan(scanId);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setStarting(false);
    }
  }

  async function onDeleteUpload(u: Upload) {
    const ok = confirm(
      `アップロード u${u.id}/（${u.originalName}）を削除します。
元のファイルと展開したソースを削除し、元に戻せません。次のスキャンからこの版の検出は出なくなります。過去のスキャンの検出結果は残ります。`,
    );
    if (!ok) return;
    setError(null);
    try {
      await api.deleteUpload(projectId, u.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function onDelete() {
    if (!project) return;
    const ok = confirm(
      `プロジェクト「${project.name}」を削除します。\nアップロードしたファイル、スキャン結果、生出力をすべて削除し、元に戻せません。`,
    );
    if (!ok) return;
    try {
      await api.deleteProject(projectId);
      location.hash = "#/";
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  if (!project) {
    return (
      <section>
        <ErrorBox error={error} />
        {!error && <Loading />}
      </section>
    );
  }

  return (
    <section>
      <p className="breadcrumb">
        <a href="#/">プロジェクト</a> / {project.name}
      </p>
      <div className="hero">
        <div className="hero-main">
          <p className="eyebrow">Project</p>
          <NameEditor project={project} onSaved={setProject} />
          <EngineList />
          <p className="muted small">4 つのツールを、ネットワークを切ったコンテナで実行します。</p>
          <TargetEditor project={project} onSaved={setProject} latestScanId={latestDone?.id ?? null} />
          <TourButton onClick={tour.start} />
        </div>
        <div className="hero-side">
          <LatestScan scan={scans[0] ?? null} />
          {canEdit && (
            <button
              type="button"
              className={active ? "primary large scan-button is-scanning" : "primary large scan-button"}
              data-tour="scan"
              onClick={onScan}
              disabled={starting || active || ingesting || uploads.length === 0}
            >
              <span className="scan-radar" aria-hidden="true" />
              {active ? "スキャン中…" : "スキャン"}
            </button>
          )}
          {canEdit && uploads.length === 0 && <p className="muted small hero-hint">先にファイルを取り込むと、スキャンできます。</p>}
          {scope && !isDefaultScope(scope) && (
            <p className="small hero-hint">
              <button type="button" className="link" onClick={() => jumpTo("project-scope")}>
                スキャンの条件
              </button>
              で、対象のファイルかツールを絞っています。
            </p>
          )}
          {canEdit && uploadTotal >= 2 && (
            <p className="warn small hero-hint" role="status">
              アップロードが {uploadTotal}{" "}
              件あり、まとめてスキャンします。古い版が残っていると、古い版の検出も混ざります。要らないアップロードは「アップロード」の一覧から削除してください。
            </p>
          )}
        </div>
      </div>
      {canEdit && <StaleDataWarning />}
      <ErrorBox error={error} />

      <div className="toc-layout project-layout">
        <Toc entries={tocEntries} label="プロジェクトの目次" tourId="toc" />
        <div className="toc-body">
          <section className="panel toc-anchor" id="project-scans" data-tour="history">
            <h2>
              <IconHistory />
              スキャン履歴
            </h2>
            {canRecheck && canEdit && (
              <div className="row callout">
                <button type="button" onClick={onRecheck} disabled={starting || active || ingesting}>
                  脆弱性 DB と照合し直す
                </button>
                <span className="muted small">
                  <code>update-db</code>{" "}
                  のあとに押すと、コードを読み直さずに、新しく公開された依存ライブラリの脆弱性を探します（数秒〜数十秒）。SAST、IaC、Secrets
                  は前回の結果を引き継ぎます。コードを変えたときは「スキャン」を押してください。
                </span>
              </div>
            )}
            {scans.length === 0 ? (
              <p className="muted">まだスキャンしていません。</p>
            ) : (
              <>
                <ul className="scan-list">
                  {(showAllScans ? scans : scans.slice(0, SCANS_SHOWN)).map((s) => (
                    <ScanItem key={s.id} scan={s} onRetry={onRetry} retryDisabled={active || starting} />
                  ))}
                </ul>
                {scans.length > SCANS_SHOWN && (
                  <div className="show-more">
                    <button type="button" onClick={() => setShowAllScans(!showAllScans)} aria-expanded={showAllScans}>
                      {showAllScans ? "表示を減らす" : `さらに表示（残り ${scans.length - SCANS_SHOWN} 件）`}
                    </button>
                  </div>
                )}
              </>
            )}
            <p className="muted small">
              スキャンは新しい {SCANS_KEPT}{" "}
              件まで保存し、それより古いものは、次のスキャンが終わったときに検出結果ごと削除します。対応状況は消えません。
            </p>
          </section>

          <section className="panel toc-anchor" id="project-uploads" data-tour="upload">
            <h2>
              <IconUpload />
              アップロード
            </h2>
            {canEdit && (
              <div className="upload-box">
                <input
                  ref={fileRef}
                  type="file"
                  accept={ACCEPT}
                  disabled={ingesting || active}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void onUpload(f);
                  }}
                />
                {uploads.length > 0 && (
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={replace}
                      disabled={ingesting || active}
                      onChange={(e) => setReplace(e.target.checked)}
                    />
                    古い版を置き換える（取り込みに成功したら、いまあるアップロードを削除する）
                  </label>
                )}
                <ul className="desc-list muted small">
                  <li>.zip / .tar.gz（リポジトリ一式）、またはソースや設定ファイル単体。上限 2GB。</li>
                  <li>アーカイブ内のシンボリックリンクと、展開先の外を指すパスは取り込みません。</li>
                  <li>スキャンはすべてのアップロードを対象にします。置き換えずに追加すると、古い版と新しい版の両方から検出が出ます。</li>
                </ul>
                {progress !== null && (
                  <progress value={progress} max={1} aria-label="アップロードの進み具合">
                    {Math.round(progress * 100)}%
                  </progress>
                )}
                <UploadCommands projectId={projectId} />
              </div>
            )}
            {uploads.length === 0 ? (
              <p className="muted">まだファイルがありません。</p>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>ファイル</th>
                      <th>種類</th>
                      <th className="num">サイズ</th>
                      <th className="num">ファイル数</th>
                      <th className="num">除外</th>
                      <th>日時</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {uploads.map((u) => (
                      <tr key={u.id}>
                        <td>
                          <code className="tag">u{u.id}/</code> {u.originalName}
                        </td>
                        <td>{u.kind}</td>
                        <td className="num">{formatBytes(u.sizeBytes)}</td>
                        <td className="num">{u.fileCount.toLocaleString()}</td>
                        <td className="num">{u.skippedCount.toLocaleString()}</td>
                        <td className="nowrap">
                          <When iso={u.createdAt} withAbsolute />
                        </td>
                        <td className="actions-cell">
                          {canEdit && (
                            <button type="button" className="danger" onClick={() => void onDeleteUpload(u)} disabled={active || ingesting}>
                              削除
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel toc-anchor" id="project-scope">
            <ScopeSection
              projectId={projectId}
              scope={scope}
              loadError={scopeError}
              onSaved={(sc) => {
                setScope(sc);
                setScopeError(null);
              }}
            />
          </section>

          <section className="panel toc-anchor" id="project-diagram">
            <DiagramSection projectId={projectId} hasUploads={uploads.length > 0} />
          </section>

          <section className="panel toc-anchor" id="project-documents">
            <DocumentSection projectId={projectId} />
          </section>

          <section className="panel toc-anchor" id="project-ai">
            <AIPolicySection project={project} onSaved={setProject} />
          </section>

          {isAdmin && (
            <section className="panel danger-zone toc-anchor" id="project-danger">
              <h2>
                <IconAlert />
                危険な操作
              </h2>
              <div className="row">
                <button type="button" className="danger" onClick={onDelete} disabled={active}>
                  プロジェクトを削除
                </button>
                <span className="muted small">アップロードしたファイル、スキャン結果、生出力をすべて削除します。元に戻せません。</span>
              </div>
            </section>
          )}
        </div>
      </div>
      {tour.node}
    </section>
  );
}

// LatestScan は、いちばん新しいスキャンの状態と優先度の内訳を、詳細の上部に出す。
function LatestScan({ scan }: { scan: ScanRun | null }) {
  if (!scan) {
    return (
      <div className="latest-scan is-empty">
        <p className="latest-label">最新のスキャン</p>
        <p className="muted small">まだスキャンしていません。</p>
      </div>
    );
  }
  const done = !isActive(scan.status);
  const viewable = done && scan.status !== "failed";
  return (
    <div className="latest-scan">
      <p className="latest-label">
        最新のスキャン <span className={`status status-${scan.status}`}>{statusLabel[scan.status]}</span>
      </p>
      <p className="latest-when">
        <When iso={scan.finishedAt ?? scan.startedAt ?? scan.createdAt} withAbsolute />
      </p>
      {viewable ? (
        <>
          <p className="latest-total">
            <span className="latest-num">{scan.counts.total.toLocaleString()}</span>
            <span className="muted small">件の検出</span>
          </p>
          <PriorityBar counts={scan.counts} large />
          <a href={`#/scans/${scan.id}`} className="button-link latest-link">
            検出結果を見る
            <IconArrow />
          </a>
        </>
      ) : (
        <p className="muted small">{done ? "スキャンに失敗しました。下の履歴で原因を確かめてください。" : "ツールを実行しています…"}</p>
      )}
    </div>
  );
}

function ScanItem({ scan, onRetry, retryDisabled }: { scan: ScanRun; onRetry: (scanId: number) => void; retryDisabled: boolean }) {
  const { canEdit } = useRole();
  const done = !isActive(scan.status);
  const failedTools = scan.tasks.filter((t) => t.status === "failed").length;
  const scanScope = scan.scope ? readScope(scan.scope) : null;
  return (
    <li className={`scan-item scan-${scan.status}`}>
      <div className="scan-head">
        <span className={`status status-${scan.status}`}>{statusLabel[scan.status]}</span>
        <span className="scan-id">#{scan.id}</span>
        {scan.kind === "recheck" && (
          <span
            className="pill"
            title="コードは読み直さず、依存ライブラリの一覧（SBOM）を新しい脆弱性 DB と照合し直しました。SAST、IaC、Secrets は元のスキャンの結果です"
          >
            再照合（#{scan.baseRunId} の SBOM）
          </span>
        )}
        {scan.scope && (
          <span
            className="pill"
            title={scanScope ? `このスキャンで使った条件: ${scopeLine(scanScope)}` : "このスキャンで使った条件の記録を読めません"}
          >
            条件で絞った
          </span>
        )}
        <When iso={scan.startedAt ?? scan.createdAt} withAbsolute />
        {done && scan.status !== "failed" && (
          <a href={`#/scans/${scan.id}`} className="button-link">
            検出結果を見る（{scan.counts.total}件）
          </a>
        )}
      </div>
      {done && scan.status !== "failed" && (
        <div className="scan-dist">
          <PriorityBar counts={scan.counts} />
          <div className="counts">
            <span className="prio prio-0">P0 {scan.counts.p0}</span>
            <span className="prio prio-1">P1 {scan.counts.p1}</span>
            <span className="prio prio-2">P2 {scan.counts.p2}</span>
            <span className="prio prio-3">P3 {scan.counts.p3}</span>
          </div>
        </div>
      )}
      {scan.error && <p className="warn small">{scan.error}</p>}
      {done && failedTools > 0 && canEdit && (
        <div className="row">
          <button
            type="button"
            onClick={() => onRetry(scan.id)}
            disabled={retryDisabled}
            title="失敗したツールだけをやり直します。成功したツールの結果は変わりません。スキャンのあとにソースを変えた場合は、新しくスキャンしてください"
          >
            失敗したツールを再実行（{failedTools}件）
          </button>
          <span className="muted small">失敗の原因（Docker の停止、update-db の未実行など）を直してから押してください</span>
        </div>
      )}
      <ul className="task-list">
        {scan.tasks.map((t) => (
          <li key={t.id} className={`task task-${t.status}`}>
            <span className="task-cat">{categoryLabel[t.category]}</span>
            <span className="task-tool">{t.tool}</span>
            <span className={`status status-${t.status}`}>{statusLabel[t.status]}</span>
            {t.attempt > 1 && <span className="muted small">{t.attempt}回目</span>}
            {t.status === "succeeded" && <span className="task-count">{t.findingCount}件</span>}
            {t.error && <span className="task-error warn small">{t.error}</span>}
          </li>
        ))}
      </ul>
    </li>
  );
}

// useOpenCounts は、スキャンの検出のうち、まだ片付いていない（未対応か対応中の）P0・P1 の件数を返す（Issue #109）。
function useOpenCounts(scanId: number | null): { p0: number; p1: number } | null {
  const [counts, setCounts] = useState<{ p0: number; p1: number } | null>(null);
  useEffect(() => {
    if (scanId === null) {
      setCounts(null);
      return;
    }
    let alive = true;
    const count = (priority: number) =>
      api.listFindings(scanId, { priority: String(priority), status: "open,in_progress", offset: 0, limit: 1 }).then((l) => l.total);
    Promise.all([count(0), count(1)])
      .then(([p0, p1]) => {
        if (alive) setCounts({ p0, p1 });
      })
      .catch(() => {
        if (alive) setCounts(null);
      });
    return () => {
      alive = false;
    };
  }, [scanId]);
  return counts;
}

// NameEditor はプロジェクトの名前を表示し、メンバー以上には変更できるようにする（Issue #204）。
// 最終的な検証（空、100文字、制御文字）はバックエンドが行う。
function NameEditor({ project, onSaved }: { project: Project; onSaved: (p: Project) => void }) {
  const { canEdit } = useRole();
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(project.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSave(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.updateProject(project.id, value.trim(), project.targetDate));
      setEditing(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (editing) {
    return (
      <>
        <form className="inline-form name-form" onSubmit={onSave}>
          <label htmlFor="project-rename" className="visually-hidden">
            プロジェクト名
          </label>
          <input id="project-rename" className="name-input" value={value} maxLength={100} onChange={(e) => setValue(e.target.value)} />
          <button type="submit" disabled={busy || value.trim() === ""}>
            保存
          </button>
          <button
            type="button"
            className="link"
            onClick={() => {
              setEditing(false);
              setError(null);
            }}
            disabled={busy}
          >
            やめる
          </button>
        </form>
        <ErrorBox error={error} />
      </>
    );
  }

  return (
    <div className="name-row">
      <h1>{project.name}</h1>
      {canEdit && (
        <button
          type="button"
          className="link"
          onClick={() => {
            setValue(project.name);
            setError(null);
            setEditing(true);
          }}
        >
          名前を変更
        </button>
      )}
    </div>
  );
}

// TargetEditor は目標日（Issue #109）と、最新のスキャンで未完了の P0・P1 の件数を表示し、目標日を変更できるようにする。
function TargetEditor({
  project,
  onSaved,
  latestScanId,
}: {
  project: Project;
  onSaved: (p: Project) => void;
  latestScanId: number | null;
}) {
  const { canEdit } = useRole();
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(project.targetDate);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const open = useOpenCounts(latestScanId);

  async function onSave(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.updateProject(project.id, project.name, value));
      setEditing(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <dl className="facts">
        <div>
          <dt>目標日</dt>
          <dd>
            {editing ? (
              <form className="inline-form target-form" onSubmit={onSave}>
                <label htmlFor="target-date" className="visually-hidden">
                  目標日
                </label>
                <input id="target-date" type="date" value={value} onChange={(e) => setValue(e.target.value)} />
                <button type="submit" disabled={busy}>
                  保存
                </button>
                <button type="button" className="link" onClick={() => setEditing(false)} disabled={busy}>
                  やめる
                </button>
                <span className="small muted">空にすると未設定になります。</span>
              </form>
            ) : (
              <>
                <TargetDay ymd={project.targetDate} />
                {canEdit && (
                  <button
                    type="button"
                    className="link"
                    onClick={() => {
                      setValue(project.targetDate);
                      setEditing(true);
                    }}
                  >
                    変更
                  </button>
                )}
              </>
            )}
          </dd>
        </div>
        {open && latestScanId !== null && (
          <div>
            <dt>未完了の P0・P1</dt>
            <dd>
              <a href={`#/scans/${latestScanId}`} className="open-counts" title="最新のスキャンで、未対応か対応中のもの">
                <span className="prio prio-0">P0 {open.p0}</span>
                <span className="prio prio-1">P1 {open.p1}</span>
              </a>
            </dd>
          </div>
        )}
        <div>
          <dt>作成</dt>
          <dd>
            <When iso={project.createdAt} withAbsolute />
          </dd>
        </div>
      </dl>
      <ErrorBox error={error} />
      <TargetHelp />
    </>
  );
}

// EngineList は、使う4つのツールと、種別ごとの短い説明のポップアップ（Issue #283）。
// 文は format.ts の categoryGuide（検出結果の画面の「種別の見方」、使い方のページと同じもの）。
// 開くのは1つだけ。もう一度押す、Esc、外側のクリックで閉じる。
function EngineList() {
  const [open, setOpen] = useState<Category | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const popoverId = useId();

  useEffect(() => {
    if (open === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(null);
    };
    const onDown = (e: MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(null);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [open]);

  const guide = categoryGuide.find((g) => g.category === open);
  return (
    <div className="engine-wrap" ref={wrap}>
      <ul className="engine-list" aria-label="使うスキャンツール" data-tour="engines">
        {categoryGuide.map((g) => (
          <li key={g.category} className={open === g.category ? "is-open" : undefined}>
            <span className="engine-cat">{categoryLabel[g.category]}</span>
            {g.tool}
            <button
              type="button"
              className="engine-help"
              aria-label={`${categoryLabel[g.category]} の説明`}
              aria-expanded={open === g.category}
              aria-controls={open === g.category ? popoverId : undefined}
              onClick={() => setOpen(open === g.category ? null : g.category)}
            >
              ?
            </button>
          </li>
        ))}
      </ul>
      {guide && (
        <section id={popoverId} className="engine-popover" aria-label={`${guide.name} の説明`}>
          <div className="engine-popover-head">
            <span className="engine-cat">{categoryLabel[guide.category]}</span>
            <strong>{guide.name}</strong>
            <span className="muted small">{guide.tool}</span>
            <button type="button" className="engine-popover-close" aria-label="説明を閉じる" onClick={() => setOpen(null)}>
              ×
            </button>
          </div>
          <dl className="engine-popover-body">
            <div>
              <dt className="engine-term">見つけるもの</dt>
              <dd className="engine-desc">{guide.finds}</dd>
            </div>
            <div className="is-step">
              <dt className="engine-term">まずすること</dt>
              <dd className="engine-desc">{guide.firstStep}</dd>
            </div>
            <div className="is-caution">
              <dt className="engine-term">注意</dt>
              <dd className="engine-desc">{guide.caution}</dd>
            </div>
          </dl>
          <p className="engine-popover-foot">
            ほかの種別との比べ方は、<a href="#/help">使い方</a>の「検出の種別」にあります。
          </p>
        </section>
      )}
    </div>
  );
}
