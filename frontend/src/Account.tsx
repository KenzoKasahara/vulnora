import { useEffect, useState } from "react";
import { api, type ApiToken } from "./api";
import { PasswordForm } from "./Auth";
import { TotpSection } from "./Totp";
import { ErrorBox, Loading, errorMessage, roleLabel, useRole } from "./common";
import { formatDate } from "./format";

// AccountSection は、設定の画面の「アカウント」（Issue #79）。自分のログイン情報（#232）、パスワードの変更、API トークンの発行と失効。
export function AccountSection({ onChanged }: { onChanged: () => void }) {
  return (
    <section className="panel">
      <LoginInfo />
      <h2>パスワード</h2>
      <p className="muted small">
        変更すると、この画面以外のログイン（ほかの端末やブラウザ）は切れます。API
        トークンは、そのまま使えます。漏れたおそれのあるトークンは、下の「API トークン」で失効させてください。
      </p>
      <PasswordForm />
      <TotpSection onChanged={onChanged} />
      <ApiTokens />
    </section>
  );
}

// LoginInfo は、ログインしている自分のアカウントの情報（Issue #232）。
// 値は、画面がすでに持っているログインの情報（GET /api/me）から出す。秘密情報は含まない。
function LoginInfo() {
  const { me } = useRole();
  if (!me) return null;
  return (
    <>
      <h2>ログイン情報</h2>
      <dl className="account-info">
        <dt>ログイン ID</dt>
        <dd>
          <code>{me.username}</code>
        </dd>
        <dt>組織</dt>
        <dd>{me.organization.name}</dd>
        <dt>ロール</dt>
        <dd>{roleLabel[me.role]}</dd>
        <dt>多要素認証</dt>
        <dd>{me.totpEnabled ? `有効（復旧コードの残り ${me.recoveryCodesLeft} 個）` : "無効"}</dd>
        <dt>作成日</dt>
        <dd>{formatDate(me.createdAt)}</dd>
      </dl>
    </>
  );
}

// ApiTokens は、CLI などから使う API トークンの一覧、発行、失効。トークンの値は、発行した直後に1回だけ表示する。
function ApiTokens() {
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [issued, setIssued] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function reload() {
    setTokens((await api.listTokens()).items);
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: 最初の表示のときだけ読む。関数は描くたびに作り直されるので、依存に入れると毎回読み直してしまう
  useEffect(() => {
    reload().catch((e) => setError(errorMessage(e)));
  }, []);

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setIssued(null);
    setCopied(false);
    setBusy(true);
    try {
      const t = await api.createToken(name.trim(), Number(days));
      setIssued(t.token);
      setName("");
      await reload();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onDelete(t: ApiToken) {
    if (!confirm(`API トークン「${t.name}」を失効させます。このトークンを使っている CLI やスクリプトは、動かなくなります。`)) return;
    setError(null);
    try {
      await api.deleteToken(t.id);
      await reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function onCopy() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <section className="panel">
      <h2>API トークン</h2>
      <p className="muted small">
        CLI（<code>vulnora scan</code> など）から使うトークンです。発行したら、環境変数 <code>VULNORA_API_TOKEN</code> に入れるか、
        <code>vulnora set-token</code> で保存してください。トークンは、あなたと同じ権限で動きます。
      </p>
      <ErrorBox error={error} />
      {issued && (
        <div className="token-issued" role="status">
          <p>
            <strong>発行しました。この値は、いましか表示されません。</strong>控えてから、この画面を離れてください。
          </p>
          <pre>
            <code>{issued}</code>
          </pre>
          <div className="row">
            <button type="button" onClick={() => void onCopy()}>
              コピー
            </button>
            {copied && <span className="muted small">コピーしました</span>}
            <button type="button" className="link" onClick={() => setIssued(null)}>
              閉じる
            </button>
          </div>
        </div>
      )}
      <form className="settings-form" onSubmit={onCreate}>
        <label>
          名前（何に使うトークンか。50 文字まで）
          <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={50} required />
        </label>
        <label>
          期限
          <select value={days} onChange={(e) => setDays(e.target.value)}>
            <option value="30">30 日</option>
            <option value="90">90 日</option>
            <option value="365">365 日</option>
            <option value="0">期限なし</option>
          </select>
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            発行
          </button>
        </div>
      </form>
      {tokens === null && !error && <Loading />}
      {tokens && tokens.length === 0 && <p className="muted small">発行したトークンはありません。</p>}
      {tokens && tokens.length > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>名前</th>
              <th>発行日時</th>
              <th>最後に使った日時</th>
              <th>期限</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {tokens.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td>{formatDate(t.createdAt)}</td>
                <td>{t.lastUsedAt ? formatDate(t.lastUsedAt) : "まだ使っていません"}</td>
                <td>
                  {t.expiresAt ? formatDate(t.expiresAt) : "なし"}
                  {t.expiresAt && new Date(t.expiresAt) < new Date() && <span className="warn">（期限切れ）</span>}
                </td>
                <td>
                  <button type="button" className="danger" onClick={() => void onDelete(t)}>
                    失効
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small">
        トークンの値は DB に置かないので、あとから表示できません。漏れたおそれがあるときは、失効させて発行し直してください。
      </p>
    </section>
  );
}
