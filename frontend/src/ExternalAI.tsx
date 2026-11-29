import { useEffect, useState, type FormEvent } from "react";
import { ApiError, api, type ExternalAISettings, type ExternalPreview } from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";
import { formatBytes, formatDate } from "./format";
import { sendLevelLabel } from "./AIPolicy";

// 外部 AI に送る前のプレビューと確認（Issue #6、#101。要件定義書 v4「AIへの送信範囲」）。
// 送る内容（システム指示と、解析対象のデータ）をそのまま見せ、本人が確認したときだけ送る。
// 送る内容は HTML にせず、テキストとして表示する。送るかを決めるのはサーバーで、ここは案内と確認のために使う。

// ExternalAIAction は、検出結果1件を外部 AI に送るボタンと、送る前の確認。送れる設定のときだけ出す。
export function ExternalAIAction({ findingId, disabled, onQueued }: { findingId: number; disabled: boolean; onQueued: () => void }) {
  const { canEdit } = useRole();
  const [settings, setSettings] = useState<ExternalAISettings | null>(null);
  const [preview, setPreview] = useState<ExternalPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!canEdit) return;
    api
      .getExternalAISettings()
      .then(setSettings)
      .catch(() => setSettings(null)); // 読めなければボタンを出さない
  }, [canEdit]);

  if (!canEdit || !settings?.enabled || !settings.configured) return null;

  async function onPreview() {
    setError(null);
    setBusy(true);
    try {
      setPreview(await api.createExternalPreview(findingId));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {!preview && (
        <button type="button" onClick={onPreview} disabled={disabled || busy}>
          外部 AI に送る…
        </button>
      )}
      <ErrorBox error={error} />
      {preview && (
        <ExternalPreviewDialog
          findingId={findingId}
          preview={preview}
          apiKeySaved={settings.apiKeySaved}
          onClose={() => setPreview(null)}
          onQueued={() => {
            setPreview(null);
            onQueued();
          }}
        />
      )}
    </>
  );
}

// ExternalPreviewDialog は、送る内容のプレビュー。確認すると、この内容だけを送る。
export function ExternalPreviewDialog({
  findingId,
  preview,
  apiKeySaved,
  onClose,
  onQueued,
}: {
  findingId: number;
  preview: ExternalPreview;
  apiKeySaved: boolean;
  onClose: () => void;
  onQueued: () => void;
}) {
  const t = preview.transmission;
  const [apiKey, setApiKey] = useState("");
  const [needKey, setNeedKey] = useState(!apiKeySaved);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onConfirm(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.confirmExternalPreview(findingId, t.id, needKey ? apiKey : undefined);
      setApiKey("");
      onQueued();
    } catch (err) {
      if (err instanceof ApiError && err.code === "api_key_required") setNeedKey(true);
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="external-preview" aria-label="外部 AI に送る内容の確認">
      <h4>外部 AI に送る内容の確認</h4>
      <dl className="small">
        <dt>送信先</dt>
        <dd>
          {t.provider} / {t.model}
        </dd>
        <dt>機密区分と送信レベル</dt>
        <dd>
          {t.classification} / {sendLevelLabel[t.sendLevel]}
        </dd>
        <dt>大きさ</dt>
        <dd>
          {formatBytes(t.payloadBytes)}（見積もり {t.estimatedTokens.toLocaleString()} トークン）
        </dd>
        <dt>確認の期限</dt>
        <dd>{formatDate(t.expiresAt)}</dd>
      </dl>
      <div className="warn small">
        <p className="desc-warn-lead">下の内容が、そのまま外部の AI に送られます。</p>
        <ul className="desc-list" aria-label="送る前の注意">
          <li>
            伏せてあるのは、決まった形式のシークレット（主なサービスのキーやトークン、秘密鍵、URL の認証情報、Authorization ヘッダーの
            Bearer と Basic の値）と、password などのキー名に代入した値だけです。
          </li>
          <li>それ以外の形の値や、顧客のコードや情報が含まれていないかを確かめてください。</li>
        </ul>
      </div>
      <details>
        <summary>システム指示</summary>
        <pre className="preview-text">{preview.system}</pre>
      </details>
      <h5>送るデータ</h5>
      <pre className="preview-text">{preview.user}</pre>
      <form className="settings-form" onSubmit={onConfirm}>
        {needKey && (
          <label>
            API キー（保存しません。この送信にだけ使います）
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              required
            />
          </label>
        )}
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            この内容を送る
          </button>
          <button type="button" onClick={onClose} disabled={busy}>
            送らない
          </button>
        </div>
      </form>
      <ErrorBox error={error} />
    </section>
  );
}
