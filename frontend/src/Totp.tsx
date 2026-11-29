import { useState } from "react";
import { api, type TotpSetup } from "./api";
import { ErrorBox, errorMessage, useRole } from "./common";

// TotpSection は、設定の画面の「多要素認証」（Issue #81）。利用者が自分で有効にする。
// 有効にすると、ログインで、パスワードのあとに認証アプリの6桁のコードを求められる。
export function TotpSection({ onChanged }: { onChanged: () => void }) {
  const { me } = useRole();
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [code, setCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(op: () => Promise<void>) {
    setError(null);
    setBusy(true);
    try {
      await op();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function onStart(e: React.FormEvent) {
    e.preventDefault();
    void run(async () => {
      setSetup(await api.startTotp(password));
      setPassword("");
      setRecoveryCodes(null);
    });
  }

  function onConfirm(e: React.FormEvent) {
    e.preventDefault();
    void run(async () => {
      const r = await api.confirmTotp(code);
      setRecoveryCodes(r.recoveryCodes);
      setCopied(false);
      setSetup(null);
      setCode("");
      onChanged();
    });
  }

  function onDisable(e: React.FormEvent) {
    e.preventDefault();
    if (!confirm("多要素認証を解除します。ログインは、パスワードだけになります。復旧コードも使えなくなります。")) return;
    void run(async () => {
      await api.disableTotp(password);
      setPassword("");
      setRecoveryCodes(null);
      onChanged();
    });
  }

  async function onCopy() {
    if (!recoveryCodes) return;
    try {
      await navigator.clipboard.writeText(recoveryCodes.join("\n"));
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  const enabled = me?.totpEnabled ?? false;

  return (
    <section className="panel">
      <h2>多要素認証（認証アプリ）</h2>
      <p className="muted small">
        有効にすると、ログインで、パスワードのあとに認証アプリ（Google Authenticator、Microsoft Authenticator、1Password
        など）の6桁のコードを求められます。パスワードが漏れても、認証アプリが無いとログインできなくなります。
      </p>
      <ErrorBox error={error} />

      {recoveryCodes && (
        <div className="token-issued" role="status">
          <p>
            <strong>多要素認証を有効にしました。次の復旧コードは、いましか表示されません。</strong>
            認証アプリを失くしたときに、コードの代わりに1つずつ（1回限り）使えます。パスワードとは別の、安全な場所に控えてください。
          </p>
          <pre>
            <code>{recoveryCodes.join("\n")}</code>
          </pre>
          <div className="row">
            <button type="button" onClick={() => void onCopy()}>
              コピー
            </button>
            {copied && <span className="muted small">コピーしました</span>}
            <button type="button" className="link" onClick={() => setRecoveryCodes(null)}>
              控えたので閉じる
            </button>
          </div>
        </div>
      )}

      {enabled && (
        <>
          <p role="status">
            状態: <strong>有効</strong>（使える復旧コード: {me?.recoveryCodesLeft ?? 0} 個）
          </p>
          {(me?.recoveryCodesLeft ?? 0) <= 2 && (
            <p className="warn small">
              復旧コードが残り少なくなっています。いちど解除してから有効にし直すと、新しい復旧コードが発行されます。
            </p>
          )}
          <form className="settings-form" onSubmit={onDisable}>
            <label>
              解除するには、いまのパスワードを入力
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
            <div className="row">
              <button type="submit" className="danger" disabled={busy}>
                多要素認証を解除
              </button>
            </div>
          </form>
        </>
      )}

      {!enabled && !setup && (
        <>
          <p role="status">状態: 無効</p>
          <form className="settings-form" onSubmit={onStart}>
            <label>
              有効にするには、いまのパスワードを入力
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
            <div className="row">
              <button type="submit" className="primary" disabled={busy}>
                登録を始める
              </button>
            </div>
          </form>
        </>
      )}

      {!enabled && setup && (
        <div className="totp-setup">
          <p>1. 認証アプリで、次の QR コードを読み取ります。読み取れないときは、キーを手で入力します。</p>
          <img src={setup.qr} alt="認証アプリに読み取らせる QR コード" className="totp-qr" />
          <p className="small">
            キー: <code>{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
          </p>
          <form className="settings-form" onSubmit={onConfirm}>
            <label>
              2. 認証アプリに表示された6桁のコードを入力
              <input
                type="text"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9 ]*"
                maxLength={8}
                required
                // biome-ignore lint/a11y/noAutofocus: ログインとコードの入力の画面は、開いたらすぐ入力できるようにする（ほかに操作するものが無い画面）
                autoFocus
              />
            </label>
            <div className="row">
              <button type="submit" className="primary" disabled={busy}>
                確認して有効にする
              </button>
              <button type="button" className="link" onClick={() => setSetup(null)} disabled={busy}>
                やめる
              </button>
            </div>
          </form>
          <p className="muted small">
            コードを確認するまで、多要素認証は有効になりません。QR コードとキーは、ほかの人に見せないでください。
          </p>
        </div>
      )}
    </section>
  );
}
