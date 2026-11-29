import { useCallback, useEffect, useRef, useState } from "react";
import { api, type ProjectDocument } from "./api";
import { ErrorBox, Loading, errorMessage, useRole } from "./common";
import { formatBytes, formatDate } from "./format";

const MAX_BYTES = 1024 ** 2;

// DocumentSection はプロジェクトの文書（仕様書など）を登録し、一覧し、本文を表示する（Issue #60）。
// 受け付けるのはテキスト（.md、.txt）だけ。本文は顧客から預かった資料で、信頼できない入力として扱う。
// HTML には変換せず、テキストのまま表示する（React が文字として出すので、タグやスクリプトは動かない）。
export function DocumentSection({ projectId }: { projectId: number }) {
  const { canEdit } = useRole();
  // null は読み込み中。
  const [documents, setDocuments] = useState<ProjectDocument[] | null>(null);
  const [total, setTotal] = useState(0);
  // 本文を開いている文書。body を取得するまでは opening に ID を入れる。
  const [opened, setOpened] = useState<ProjectDocument | null>(null);
  const [opening, setOpening] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const list = await api.listDocuments(projectId);
      setDocuments(list.items);
      setTotal(list.total);
    } catch (e) {
      setDocuments([]);
      setError(errorMessage(e));
    }
  }, [projectId]);

  useEffect(() => {
    setOpened(null);
    void load();
  }, [load]);

  async function onUpload(file: File) {
    setError(null);
    if (file.size > MAX_BYTES) {
      setError("ファイルサイズが上限（1MB）を超えています");
    } else {
      setBusy(true);
      try {
        await api.uploadDocument(projectId, file);
        await load();
      } catch (e) {
        setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    }
    if (fileRef.current) fileRef.current.value = "";
  }

  async function onToggle(d: ProjectDocument) {
    if (opened?.id === d.id) {
      setOpened(null);
      return;
    }
    setError(null);
    setOpening(d.id);
    try {
      setOpened(await api.getDocument(projectId, d.id));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setOpening(null);
    }
  }

  // AI 解析に使うかを切り替える（Issue #63）。次に解析するときから効く。
  async function onUseForAI(d: ProjectDocument, use: boolean) {
    setBusy(true);
    setError(null);
    try {
      const updated = await api.setDocumentUseForAI(projectId, d.id, use);
      setDocuments((list) => list?.map((x) => (x.id === d.id ? updated : x)) ?? null);
      if (opened?.id === d.id) setOpened({ ...opened, useForAI: updated.useForAI });
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function onDelete(d: ProjectDocument) {
    if (!confirm(`文書「${d.name}」を削除します。元に戻せません。`)) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteDocument(projectId, d.id);
      if (opened?.id === d.id) setOpened(null);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h2>文書</h2>
      {/* 説明は、要点の1行と短い箇条書きにする（Issue #234）。細かい値は docs/usage.md に任せる。 */}
      <p className="document-lead">
        AI 解析の参考資料です。仕様書や設計メモに書かれた前提（公開範囲、入力の受け付け方など）を踏まえた解説になります。
      </p>
      <ul className="desc-list muted small" aria-label="文書の扱い">
        <li>AI に渡るのは「AI 解析に使う」を付けた文書だけです（既定はオフ）。</li>
        <li>渡すのは、検出結果に関係する箇所だけです（1件あたり 3,000 字まで）。解析結果の「参考にした文書」で確かめられます。</li>
        <li>文書はスキャンの対象にはなりません。優先度・ステータス・例外は変わりません。</li>
        <li>
          外部の AI
          への送信は既定で無効です。管理者が有効にし、送信レベルを「ファイル全体と文書」にしたときだけ、外部へ送る内容に入ります（送る前にプレビューで確かめます）。
        </li>
      </ul>
      <ErrorBox error={error} />
      {canEdit && (
        <div className="upload-box">
          <label className="check">
            文書を登録:
            <input
              ref={fileRef}
              type="file"
              accept=".md,.txt"
              disabled={busy}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void onUpload(f);
              }}
            />
          </label>
          <p className="muted small">
            .md か .txt（UTF-8 のテキスト、上限 1MB）。PDF、Word、画像は登録できません。API キーやパスワードらしい値は、[MASKED]
            に置き換えてから保存します。
          </p>
        </div>
      )}
      {documents === null && <Loading />}
      {documents?.length === 0 && <p className="muted">まだ文書がありません。</p>}
      {documents && documents.length > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>文書</th>
              <th>形式</th>
              <th className="num">サイズ</th>
              <th>AI 解析</th>
              <th>日時</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {documents.map((d) => (
              <tr key={d.id}>
                <td>
                  {d.name}
                  {d.masked && <span className="muted small">（一部を伏せて保存）</span>}
                </td>
                <td>{d.format}</td>
                <td className="num">{formatBytes(d.sizeBytes)}</td>
                <td>
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={d.useForAI}
                      disabled={busy || !canEdit}
                      onChange={(e) => void onUseForAI(d, e.target.checked)}
                    />
                    使う
                  </label>
                </td>
                <td>{formatDate(d.createdAt)}</td>
                <td>
                  <div className="diagram-actions">
                    <button type="button" onClick={() => void onToggle(d)} disabled={opening !== null} aria-expanded={opened?.id === d.id}>
                      {opened?.id === d.id ? "閉じる" : "読む"}
                    </button>
                    {canEdit && (
                      <button type="button" className="danger" onClick={() => void onDelete(d)} disabled={busy}>
                        削除
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {documents && total > documents.length && (
        <p className="muted small">
          {total} 件のうち、新しい {documents.length} 件を表示しています。
        </p>
      )}
      {opened && (
        <div className="document">
          <p className="small">
            <strong>{opened.name}</strong>
            <span className="muted"> ／ 登録: {formatDate(opened.createdAt)}</span>
          </p>
          {opened.masked && (
            <p className="muted small">
              API キーやパスワードらしい値を [MASKED] に置き換えて保存しています。元の値はこのアプリには残っていません。
            </p>
          )}
          {/* biome-ignore lint/a11y/noNoninteractiveTabindex: 長い本文はこの枠の中でスクロールするので、キーボードでも動かせるようにする */}
          <pre className="document-text" tabIndex={0}>
            {opened.body}
          </pre>
        </div>
      )}
    </>
  );
}
