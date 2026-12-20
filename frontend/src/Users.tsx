import { useEffect, useState } from "react";
import { api, type Me, type User } from "./api";
import { ErrorBox, Loading, errorMessage, roleLabel, useRole } from "./common";
import { formatDate } from "./format";

const ROLES: Me["role"][] = ["admin", "member", "viewer"];

// 仮のパスワードを、誰の分として表示するか。
interface Issued {
  username: string;
  password: string;
  reason: "created" | "reset";
}

// UsersSection は、利用者の管理（Issue #80）。管理者だけに出す。
// メールの送信は持たないので、利用者の追加とパスワードの再設定では、仮のパスワードを1回だけ表示し、管理者が本人に渡す。
export function UsersSection() {
  const { me } = useRole();
  const [users, setUsers] = useState<User[] | null>(null);
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Me["role"]>("member");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function reload() {
    setUsers((await api.listUsers()).items);
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: 最初の表示のときだけ読む。関数は描くたびに作り直されるので、依存に入れると毎回読み直してしまう
  useEffect(() => {
    reload().catch((e) => setError(errorMessage(e)));
  }, []);

  // run は操作を1つ実行し、一覧を読み直す。失敗したらエラーを出す。
  async function run(op: () => Promise<void>) {
    setError(null);
    setBusy(true);
    try {
      await op();
      await reload();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function show(i: Issued) {
    setIssued(i);
    setCopied(false);
  }

  function onCreate(e: React.FormEvent) {
    e.preventDefault();
    void run(async () => {
      const u = await api.createUser(username.trim(), role);
      show({ username: u.username, password: u.temporaryPassword, reason: "created" });
      setUsername("");
    });
  }

  function onRole(u: User, next: Me["role"]) {
    if (next === u.role) return;
    if (!confirm(`${u.username} のロールを「${roleLabel[next]}」に変えます。この利用者のログインは切れます。`)) return;
    void run(async () => {
      await api.updateUser(u.id, next, u.disabled);
    });
  }

  function onDisable(u: User) {
    const msg = u.disabled
      ? `${u.username} を再開します。ログインできるようになります。`
      : `${u.username} を停止します。ログインと API トークンが使えなくなります。データとアカウントは残ります。`;
    if (!confirm(msg)) return;
    void run(async () => {
      await api.updateUser(u.id, u.role, !u.disabled);
    });
  }

  function onReset(u: User) {
    if (!confirm(`${u.username} のパスワードを仮のものに戻します。いまのパスワードとログインは使えなくなります。`)) return;
    void run(async () => {
      const r = await api.resetUserPassword(u.id);
      show({ username: r.username, password: r.temporaryPassword, reason: "reset" });
    });
  }

  function onResetTotp(u: User) {
    if (
      !confirm(
        `${u.username} の多要素認証を解除します。この利用者は、パスワードだけでログインできるようになります。本人から頼まれたことを、別の方法で確かめてから行ってください。`,
      )
    )
      return;
    void run(async () => {
      await api.resetUserTotp(u.id);
    });
  }

  function onDelete(u: User) {
    if (
      !confirm(
        `${u.username} のアカウントを削除します。元に戻せません。\n\nこの利用者が作ったプロジェクトと結果は残ります。操作の履歴には「削除済みの利用者」と表示されます。`,
      )
    )
      return;
    void run(async () => {
      await api.deleteUser(u.id);
    });
  }

  async function onCopy() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued.password);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <section className="panel">
      <h2>利用者</h2>
      <p className="muted small">
        利用者を追加すると、仮のパスワードが表示されます。本人に渡してください。本人は、最初のログインで新しいパスワードに変えます。
      </p>
      <ul className="desc-list muted small" aria-label="ロール">
        <li>閲覧者: 見るだけ</li>
        <li>メンバー: スキャンし、対応状況を変える</li>
        <li>管理者: 設定と利用者の管理、プロジェクトの削除</li>
      </ul>
      <ErrorBox error={error} />
      {issued && (
        <div className="token-issued" role="status">
          <p>
            <strong>
              {issued.username} の仮のパスワードです。
              {issued.reason === "created" ? "アカウントを作りました。" : "パスワードを戻しました。"}
              この値は、いましか表示されません。
            </strong>
            本人に、ほかの人に見られない方法で渡してください。
          </p>
          <pre>
            <code>{issued.password}</code>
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
          メールアドレス（本人がログインに使います。確認のメールは送りません）
          <input
            type="email"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            maxLength={254}
            autoCapitalize="none"
            spellCheck={false}
            autoComplete="off"
            required
          />
        </label>
        <label>
          ロール
          <select value={role} onChange={(e) => setRole(e.target.value as Me["role"])}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {roleLabel[r]}
              </option>
            ))}
          </select>
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            利用者を追加
          </button>
        </div>
      </form>
      {users === null && !error && <Loading />}
      {users && (
        <table className="table">
          <thead>
            <tr>
              <th>メールアドレス</th>
              <th>ロール</th>
              <th>状態</th>
              <th>多要素認証</th>
              <th>作成日時</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const self = u.id === me?.id;
              return (
                <tr key={u.id}>
                  <td>
                    {u.username}
                    {self && <span className="muted small">（自分）</span>}
                  </td>
                  <td>
                    <label className="visually-hidden" htmlFor={`user-role-${u.id}`}>
                      {u.username} のロール
                    </label>
                    <select
                      id={`user-role-${u.id}`}
                      value={u.role}
                      disabled={busy}
                      onChange={(e) => onRole(u, e.target.value as Me["role"])}
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {roleLabel[r]}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    {u.disabled ? <span className="warn">停止中</span> : "有効"}
                    {u.mustChangePassword && <span className="muted small">（仮のパスワード）</span>}
                  </td>
                  <td>{u.totpEnabled ? "有効" : <span className="muted">無効</span>}</td>
                  <td>{formatDate(u.createdAt)}</td>
                  <td>
                    <div className="user-actions">
                      {u.totpEnabled && !self && (
                        <button type="button" onClick={() => onResetTotp(u)} disabled={busy}>
                          多要素認証を解除
                        </button>
                      )}
                      <button type="button" onClick={() => onReset(u)} disabled={busy}>
                        パスワードを再設定
                      </button>
                      {!self && (
                        <>
                          <button type="button" onClick={() => onDisable(u)} disabled={busy}>
                            {u.disabled ? "再開" : "停止"}
                          </button>
                          <button type="button" className="danger" onClick={() => onDelete(u)} disabled={busy}>
                            削除
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <p className="muted small">
        最後の管理者は、停止、削除、ロールの変更ができません。ロールの変更、停止、パスワードの再設定をすると、その利用者のログインは切れます。パスワードの再設定では
        API
        トークンは残り、本人が新しいパスワードを決めるまでは、データの読み書きに使えません。漏れたおそれがあるときは、本人に失効させてもらうか、利用者を停止してください。
      </p>
    </section>
  );
}
