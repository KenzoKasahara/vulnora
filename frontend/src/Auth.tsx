import { useState } from "react";
import { ApiError, api, type Me } from "./api";
import { ErrorBox, errorMessage } from "./common";
import { Logo } from "./icons";

// ログインの前に出す画面（Issue #79）: ログイン、最初のアカウントの作成、パスワードの変更。

const PASSWORD_RULE = "12 文字以上。よく使われるものと、メールアドレスを含むものは使えません。";

// LoginForm はメールアドレスとパスワードでログインする（ログインの ID はメールアドレス。Issue #86）。
export function LoginForm({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  // needCode は、多要素認証のコードを求められている（パスワードは通った）ことを表す（Issue #81）。
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      onLogin(await api.login(username, password, needCode ? code.trim() : ""));
    } catch (err) {
      if (err instanceof ApiError && err.code === "totp_required") {
        // パスワードは合っている。コードの入力欄を出す（エラーとしては見せない）。
        setNeedCode(true);
      } else if (err instanceof ApiError && err.code === "totp_failed") {
        setError(errorMessage(err));
        setCode("");
      } else {
        setError(errorMessage(err));
        setPassword("");
        setNeedCode(false);
        setCode("");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="auth-card">
      <span className="auth-mark">
        <Logo size={44} />
      </span>
      <h1>ログイン</h1>
      <ErrorBox error={error} />
      <form className="settings-form" onSubmit={onSubmit}>
        <label>
          メールアドレス
          <input
            type="email"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            // biome-ignore lint/a11y/noAutofocus: ログインとコードの入力の画面は、開いたらすぐ入力できるようにする（ほかに操作するものが無い画面）
            autoFocus
          />
        </label>
        <label>
          パスワード
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        {needCode && (
          <label>
            認証アプリの6桁のコード（認証アプリが無いときは、復旧コード）
            <input
              type="text"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={32}
              required
              // biome-ignore lint/a11y/noAutofocus: ログインとコードの入力の画面は、開いたらすぐ入力できるようにする（ほかに操作するものが無い画面）
              autoFocus
            />
          </label>
        )}
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            ログイン
          </button>
        </div>
      </form>
      <p className="muted small">
        パスワードを忘れたときや、認証アプリも復旧コードも無いときは、管理者に再設定を頼んでください。管理者本人のときは、サーバーで{" "}
        <code>vulnora reset-password -user メールアドレス</code>
        を実行すると、仮のパスワードに戻せます（<code>-reset-totp</code> を付けると、多要素認証も解除します）。
      </p>
    </section>
  );
}

// SetupForm は最初のアカウント（管理者）を作る。code は、起動時に表示された URL に付いていた1回限りのコード。
export function SetupForm({ code, onDone }: { code: string; onDone: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError("確認用のパスワードが一致しません");
      return;
    }
    setBusy(true);
    try {
      onDone(await api.setup(code, username, password));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="auth-card">
      <span className="auth-mark">
        <Logo size={44} />
      </span>
      <h1>最初のアカウントを作る</h1>
      <p className="muted small">このアカウントは管理者になります。パスワードは、このアプリの中にハッシュ化して保存します。</p>
      <ErrorBox error={error} />
      <form className="settings-form" onSubmit={onSubmit}>
        <label>
          メールアドレス（ログインに使います。確認のメールは送りません）
          <input
            type="email"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            // biome-ignore lint/a11y/noAutofocus: ログインとコードの入力の画面は、開いたらすぐ入力できるようにする（ほかに操作するものが無い画面）
            autoFocus
          />
        </label>
        <label>
          パスワード（{PASSWORD_RULE}）
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />
        </label>
        <label>
          パスワード（確認）
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            アカウントを作る
          </button>
        </div>
      </form>
    </section>
  );
}

// SetupInstructions は、アカウントがまだ無く、URL にコードも付いていないときの案内。
export function SetupInstructions() {
  return (
    <section className="auth-card">
      <span className="auth-mark">
        <Logo size={44} />
      </span>
      <h1>最初のアカウントを作ってください</h1>
      <p>
        まだアカウントがありません。最初のアカウント（管理者）は、起動時に表示される
        URL（1回限り、10分で失効）からだけ作れます。次のコマンドで URL を発行し、表示された URL をこのブラウザで開いてください。
      </p>
      <h2>Docker で動かしている場合</h2>
      <pre>
        <code>docker compose -f infra/compose.yaml exec vulnora vulnora setup-url</code>
      </pre>
      <h2>ホストで動かしている場合</h2>
      <pre>
        <code>vulnora setup-url</code>
      </pre>
      <p className="muted small">URL を発行し直すと、それより前の URL は使えなくなります。アプリを再起動する必要はありません。</p>
    </section>
  );
}

// PasswordForm は自分のパスワードを変える。設定の画面と、仮のパスワードでログインしたあとの画面で使う。
export function PasswordForm({ onChanged }: { onChanged?: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(false);
    if (next !== confirm) {
      setError("確認用のパスワードが一致しません");
      return;
    }
    setBusy(true);
    try {
      await api.changePassword(current, next);
      setCurrent("");
      setNext("");
      setConfirm("");
      setSaved(true);
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <ErrorBox error={error} />
      <form className="settings-form" onSubmit={onSubmit}>
        <label>
          いまのパスワード
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
        </label>
        <label>
          新しいパスワード（{PASSWORD_RULE}）
          <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required />
        </label>
        <label>
          新しいパスワード（確認）
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            パスワードを変更
          </button>
          {saved && (
            <span className="muted small" role="status">
              変更しました。ほかの端末やブラウザのログインは切れました
            </span>
          )}
        </div>
      </form>
    </>
  );
}

// PasswordChangeRequired は、仮のパスワードでログインした利用者に、パスワードの変更を求める。変えるまで、ほかの画面は使えない。
export function PasswordChangeRequired({ onChanged }: { onChanged: () => void }) {
  return (
    <section className="auth-card">
      <span className="auth-mark">
        <Logo size={44} />
      </span>
      <h1>パスワードを変更してください</h1>
      <p className="muted small">仮のパスワードでログインしています。新しいパスワードに変えると、続けて使えます。</p>
      <PasswordForm onChanged={onChanged} />
    </section>
  );
}
