import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { api, type Diagram, type DiagramCandidate, type DiagramOrigin } from "./api";
import { ErrorBox, Loading, errorMessage, useRole } from "./common";
import { formatDate } from "./format";

const originLabel: Record<DiagramOrigin, string> = {
  repo: "リポジトリにあった図",
  upload: "アップロードした図",
  iac: "IaC から作成",
  source: "ソースから推定して作成",
  image: "画像から AI で読み取った下書き",
};

const MAX_BYTES = 1024 ** 2;
const MAX_IMAGE_BYTES = 10 * 1024 ** 2;

// DiagramSection はプロジェクトのシステム構成図を表示し、用意する（Issue #37）。
// 入手元は、リポジトリにある図、別途アップロードした図、IaC やソースからの作成の3通り。
// 構成図はアプリの中（DB）に持ち、利用者のリポジトリには書き込まない。
export function DiagramSection({ projectId, hasUploads }: { projectId: number; hasUploads: boolean }) {
  const { canEdit } = useRole();
  // undefined は読み込み中、null はまだ無い。
  const [diagram, setDiagram] = useState<Diagram | null | undefined>(undefined);
  const [candidates, setCandidates] = useState<DiagramCandidate[] | null>(null);
  const [busy, setBusy] = useState(false);
  // 画像を読み取っている間は true。数十秒〜数分かかる。
  const [reading, setReading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const imageRef = useRef<HTMLInputElement>(null);
  // 画像の読み取りの要求。取り消すと、サーバーもローカルの AI への問い合わせを止める（Issue #140）。
  const readingRef = useRef<AbortController | null>(null);

  // 画面を離れたら、読み取りも止める。
  useEffect(() => () => readingRef.current?.abort(), []);

  useEffect(() => {
    api
      .getDiagram(projectId)
      .then(setDiagram)
      .catch((e) => {
        setDiagram(null);
        setError(errorMessage(e));
      });
  }, [projectId]);

  // run は構成図を用意する操作を1つ実行する。いまの図があれば、置き換える前に確かめる。
  const run = useCallback(
    async (action: () => Promise<Diagram>) => {
      if (diagram && !confirm("いまの構成図を置き換えます。元に戻せません。")) return;
      setBusy(true);
      setError(null);
      try {
        setDiagram(await action());
        setCandidates(null);
      } catch (e) {
        // 利用者が中止した読み取りは、エラーとして出さない。
        if (!(e instanceof DOMException && e.name === "AbortError")) setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    },
    [diagram],
  );

  async function onFind() {
    setBusy(true);
    setError(null);
    try {
      setCandidates((await api.listDiagramCandidates(projectId)).items);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function onUpload(file: File) {
    if (file.size > MAX_BYTES) {
      setError("ファイルサイズが上限（1MB）を超えています");
    } else {
      await run(() => api.uploadDiagram(projectId, file));
    }
    if (fileRef.current) fileRef.current.value = "";
  }

  // 構成図の画像をローカルのモデルで読み取り、下書きを作る（Issue #70）。
  async function onUploadImage(file: File) {
    if (file.size > MAX_IMAGE_BYTES) {
      setError("画像のファイルサイズが上限（10MB）を超えています");
    } else {
      const ac = new AbortController();
      readingRef.current = ac;
      setReading(true);
      try {
        await run(() => api.uploadDiagramImage(projectId, file, ac.signal));
      } finally {
        readingRef.current = null;
        setReading(false);
      }
    }
    if (imageRef.current) imageRef.current.value = "";
  }

  async function onDownload() {
    setError(null);
    try {
      await api.downloadDiagram(projectId);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function onDelete() {
    if (!confirm("構成図を削除します。元に戻せません。")) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteDiagram(projectId);
      setDiagram(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h2>
        システム構成図
        {diagram && (
          <span className="new-badge diagram-set-badge" title="この構成図が優先度の判定などに使われます">
            登録済み
          </span>
        )}
      </h2>
      <p className="muted small">
        構成図はこのアプリの中に保存し、リポジトリには書き込みません。リポジトリに置きたいときは、ダウンロードしたファイルを自分でコミットしてください。
      </p>
      <ErrorBox error={error} />
      {diagram === undefined && <Loading />}
      {diagram === null && <p className="muted">まだ構成図がありません。下のいずれかの方法で用意してください。</p>}
      {diagram && (
        <div className="diagram">
          <p className="small">
            入手元: {originLabel[diagram.origin]}
            {diagram.sourcePath && (
              <>
                （<code>{diagram.sourcePath}</code>）
              </>
            )}
            <span className="muted"> ／ 更新: {formatDate(diagram.updatedAt)}</span>
          </p>
          {diagram.inferred && diagram.origin !== "image" && (
            <p className="warn-box" role="status">
              この構成図はソース（依存関係のファイル）からの推定で、不完全な可能性があります。実際の構成と合っているか確認してください。
            </p>
          )}
          {diagram.origin === "image" && (
            <p className="warn-box" role="status">
              この構成図は、画像の構成図をローカルの AI（{diagram.model}
              ）で読み取った下書きです。矢印の向きやつながりを読み違えることがあります（検証では 10 本中 1
              本ほど）。下の元の画像と見比べ、違っていればダウンロードして直し、アップロードし直してください。
            </p>
          )}
          {diagram.origin === "iac" && (
            <p className="muted small">
              IaC（Docker Compose、Kubernetes、Terraform）から機械的に作成した図です。読み取れなかった部分は図に出ません。
            </p>
          )}
          <MermaidView text={diagram.mermaid} />
          {diagram.hasImage && (
            <details open>
              <summary>元の画像</summary>
              <div className="diagram-view">
                <img src={api.diagramImageUrl(projectId, diagram.updatedAt)} alt="アップロードした構成図の画像" />
              </div>
            </details>
          )}
          <details>
            <summary>Mermaid のテキストを見る</summary>
            <pre className="diagram-text">
              <code>{diagram.mermaid}</code>
            </pre>
          </details>
          <div className="diagram-actions">
            <button type="button" onClick={() => void onDownload()} disabled={busy}>
              ダウンロード（.md）
            </button>
            {canEdit && (
              <button type="button" className="danger" onClick={() => void onDelete()} disabled={busy}>
                構成図を削除
              </button>
            )}
          </div>
        </div>
      )}

      {canEdit && (
        <PrepareBox registered={!!diagram}>
          <div className="diagram-actions">
            <button type="button" onClick={() => void onFind()} disabled={busy || !hasUploads}>
              リポジトリにある図を探す
            </button>
            <button type="button" onClick={() => void run(() => api.generateDiagram(projectId))} disabled={busy || !hasUploads}>
              IaC・ソースから作成
            </button>
            <label className="check">
              画像から作成:
              <input
                ref={imageRef}
                type="file"
                accept=".png,.jpg,.jpeg,image/png,image/jpeg"
                disabled={busy}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void onUploadImage(f);
                }}
              />
            </label>
            <label className="check">
              構成図をアップロード:
              <input
                ref={fileRef}
                type="file"
                accept=".mmd,.md"
                disabled={busy}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void onUpload(f);
                }}
              />
            </label>
          </div>
          <ul className="desc-list muted small" aria-label="構成図の用意の仕方">
            <li>「探す」: 取り込んだリポジトリの .md と .mmd から、Mermaid の構成図を探します。</li>
            <li>
              「作成」: Docker Compose、Kubernetes、Terraform
              から作ります。無ければ、依存関係のファイルから推定します（対象のコードは実行しません）。
            </li>
            <li>アップロード: .mmd か、Mermaid のコードブロックを含む .md（上限 1MB）。</li>
            <li>
              「画像から作成」: 構成図の画像（PNG、JPEG、上限 10MB）を、この PC のローカルの AI
              で読み取って下書きを作ります（数十秒〜数分）。
            </li>
          </ul>
          {!hasUploads && <p className="muted small">「探す」と「作成」は、先にリポジトリをアップロードすると使えます。</p>}
          {reading && (
            <p className="muted small" role="status">
              画像を読み取っています。数十秒〜数分かかります（ローカルの AI。画像はこの PC の外に送りません）。{" "}
              <button type="button" onClick={() => readingRef.current?.abort()}>
                中止
              </button>
            </p>
          )}
          {candidates && candidates.length === 0 && (
            <p className="muted">リポジトリの中に Mermaid の構成図は見つかりませんでした。作成するか、アップロードしてください。</p>
          )}
          {candidates && candidates.length > 0 && (
            <ul className="diagram-candidates">
              {candidates.map((c) => (
                <li key={c.key}>
                  <div className="diagram-actions">
                    <span>
                      <code>{c.path}</code>
                      <span className="muted small">（{c.index} 番目の図）</span>
                    </span>
                    <button type="button" onClick={() => void run(() => api.adoptDiagramCandidate(projectId, c.key))} disabled={busy}>
                      この図を使う
                    </button>
                  </div>
                  <details>
                    <summary>図を見る</summary>
                    <CandidatePreview text={c.mermaid} />
                  </details>
                </li>
              ))}
            </ul>
          )}
        </PrepareBox>
      )}
    </>
  );
}

// PrepareBox は、構成図を用意するメニューを囲む（Issue #228）。
// 構成図が無いときは開いたまま出す。登録済みのときは、置き換えの操作が目立たないよう折りたたむ。
function PrepareBox({ registered, children }: { registered: boolean; children: ReactNode }) {
  if (!registered) return <div className="upload-box">{children}</div>;
  return (
    <details className="upload-box diagram-replace">
      <summary className="diagram-replace-summary">別の構成図に置き換える</summary>
      {children}
    </details>
  );
}

// CandidatePreview は、開かれたときだけ図を描く（候補が多いときに全部を描かないため）。
function CandidatePreview({ text }: { text: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const details = ref.current?.closest("details");
    if (!details) return;
    const onToggle = () => setOpen(details.open);
    details.addEventListener("toggle", onToggle);
    return () => details.removeEventListener("toggle", onToggle);
  }, []);
  return <div ref={ref}>{open && <MermaidView text={text} />}</div>;
}

let renderSeq = 0;

// sizeSvg は SVG に幅と高さを付ける。img で表示するとき、viewBox だけでは大きさが決まらないため。
function sizeSvg(svg: string): string {
  const doc = new DOMParser().parseFromString(svg, "image/svg+xml");
  const root = doc.documentElement;
  if (root.nodeName !== "svg") return svg;
  const [, , width, height] = (root.getAttribute("viewBox") ?? "")
    .trim()
    .split(/[\s,]+/)
    .map(Number);
  if (width === undefined || height === undefined || !Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0)
    return svg;
  root.setAttribute("width", String(Math.ceil(width)));
  root.setAttribute("height", String(Math.ceil(height)));
  root.removeAttribute("style");
  return new XMLSerializer().serializeToString(root);
}

// MermaidView は Mermaid のテキストを図として表示する。
//
// 図の中身は取り込んだリポジトリやアップロードから来るので、信頼できない入力として扱う。
// Mermaid は securityLevel: "strict"（クリックの動作やスクリプトを無効にする）で動かし、
// できた SVG は DOM に差し込まずに img で表示する。img の中の SVG ではスクリプトが動かず、外部の読み込みもできない。
// Mermaid は大きいので、図を表示するときにだけ読み込む。
function MermaidView({ text }: { text: string }) {
  const [src, setSrc] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setSrc(null);
    setFailed(false);
    const id = `vulnora-diagram-${++renderSeq}`;
    void (async () => {
      let sheet: CSSStyleSheet | undefined;
      try {
        const { default: mermaid } = await import("mermaid");
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: "strict",
          htmlLabels: false,
          theme: "neutral",
          suppressErrorRendering: true,
          // 図の中の設定（frontmatter やディレクティブ）で上書きさせない項目。Mermaid の既定の項目に layout を足す。
          // ELK のレイアウト（layout: elk）を指定した図も、いつものレイアウト（dagre）で描く（Issue #93。elkjs は成果物に入れていない）。
          layout: "dagre",
          secure: ["secure", "securityLevel", "startOnLoad", "maxTextSize", "suppressErrorRendering", "maxEdges", "layout"],
          // 文字の幅は画面のフォントで測られるので、図のフォントも画面と同じにする。
          fontFamily: getComputedStyle(document.body).fontFamily,
        });
        let { svg } = await mermaid.render(id, text);
        // Mermaid は図の中に <style> を入れて文字の大きさを測るが、このアプリの CSP（style-src 'self'）はそれを止めるので、
        // 1回目は文字の位置がずれる。CSP を緩めずに済むよう、1回目の出力から取り出したスタイルを
        // CSSOM（CSP の対象外）で一時的に当てて、もう一度描く。スタイルは図の ID で絞られていて、画面のほかの部分には効かない。
        const css = new DOMParser().parseFromString(svg, "image/svg+xml").querySelector("style")?.textContent;
        if (css) {
          sheet = new CSSStyleSheet();
          sheet.replaceSync(css);
          document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
          ({ svg } = await mermaid.render(id, text));
        }
        if (!cancelled) setSrc(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(sizeSvg(svg))}`);
      } catch {
        if (!cancelled) setFailed(true);
      } finally {
        if (sheet) document.adoptedStyleSheets = document.adoptedStyleSheets.filter((x) => x !== sheet);
        // 描画に失敗すると、Mermaid が作業用の要素を残すことがある。
        document.getElementById(id)?.remove();
        document.getElementById(`d${id}`)?.remove();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [text]);

  if (failed) {
    return (
      <p className="warn-box" role="status">
        この構成図は図として表示できませんでした。Mermaid の書き方に誤りがある可能性があります。
      </p>
    );
  }
  if (!src) return <Loading />;
  return (
    <div className="diagram-view">
      <img src={src} alt="システム構成図" />
    </div>
  );
}
