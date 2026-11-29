import { useCallback, useEffect, useState } from "react";
import { ProjectList } from "./ProjectList";
import { ProjectDetail } from "./ProjectDetail";
import { Findings } from "./Findings";
import { Settings } from "./Settings";
import { Help } from "./Help";
import { LoginForm, PasswordChangeRequired, SetupForm, SetupInstructions } from "./Auth";
import { ErrorBox, Loading, MeContext, errorMessage, roleLabel } from "./common";
import { ApiError, PASSWORD_CHANGE_EVENT, UNAUTHORIZED_EVENT, api, type Me } from "./api";
import { IconFolder, IconHelp, IconLogout, IconSettings, Logo } from "./icons";

// 画面が少ないため、ルーティングライブラリは使わず URL のハッシュで切り替える。
//   #/                      プロジェクト一覧
//   #/projects/{id}         プロジェクト詳細（アップロード、スキャン）
//   #/scans/{id}            検出結果
//   #/settings              設定（アカウント、AI の接続先、プロンプト）
//   #/help                  使い方（docs/usage.md。Issue #206）
type Route =
  | { name: "projects" }
  | { name: "project"; id: number }
  | { name: "scan"; id: number }
  | { name: "settings" }
  | { name: "help" };

function parseRoute(hash: string): Route {
  if (hash === "#/settings") return { name: "settings" };
  if (hash === "#/help") return { name: "help" };
  const m = hash.match(/^#\/(projects|scans)\/(\d+)$/);
  if (m) {
    const id = Number(m[2]);
    return m[1] === "projects" ? { name: "project", id } : { name: "scan", id };
  }
  return { name: "projects" };
}

// 画面の状態（Issue #79）。ログインしていなければ、ログインか、最初のアカウントの作成を出す。
type AuthState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "login" }
  | { kind: "setup"; code: string } // 最初のアカウントを作る（URL にコードが付いていた）
  | { kind: "setupNeeded" } // アカウントがまだ無いが、コードも無い
  | { kind: "app"; me: Me };

// takeSetupCode は、最初のアカウント用の URL（/setup?code=…）からコードを取り出し、URL から消す。
// コードをアドレスバーや履歴に残さないため。
function takeSetupCode(): string {
  if (location.pathname !== "/setup") return "";
  const code = new URLSearchParams(location.search).get("code") ?? "";
  history.replaceState(null, "", "/");
  return code;
}

// 読み込みのときに1回だけ取り出す（コンポーネントの中で取り出すと、開発時の2回の描画で失われる）。
const setupCode = takeSetupCode();

export function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(location.hash));
  const [auth, setAuth] = useState<AuthState>({ kind: "loading" });

  // いまの状態をサーバーに確かめる。ログインしていなければ、アカウントがあるかどうかで出す画面を決める。
  const refresh = useCallback(async () => {
    try {
      setAuth({ kind: "app", me: await api.getMe() });
      return;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 401) {
        setAuth({ kind: "error", message: errorMessage(e) });
        return;
      }
    }
    try {
      const { setupRequired } = await api.authStatus();
      if (!setupRequired) setAuth({ kind: "login" });
      else if (setupCode) setAuth({ kind: "setup", code: setupCode });
      else setAuth({ kind: "setupNeeded" });
    } catch (e) {
      setAuth({ kind: "error", message: errorMessage(e) });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    // 使っている途中でセッションが切れたら、ログインの画面に戻す。
    const onUnauthorized = () => setAuth((cur) => (cur.kind === "app" ? { kind: "login" } : cur));
    // パスワードの変更を求められたら（管理者が再設定した）、状態を取り直す。
    const onPasswordChange = () => void refresh();
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    window.addEventListener(PASSWORD_CHANGE_EVENT, onPasswordChange);
    return () => {
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
      window.removeEventListener(PASSWORD_CHANGE_EVENT, onPasswordChange);
    };
  }, [refresh]);

  useEffect(() => {
    const onHash = () => setRoute(parseRoute(location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  async function onLogout() {
    try {
      await api.logout();
    } catch {
      // セッションがすでに切れていても、ログインの画面に戻す。
    }
    setAuth({ kind: "login" });
  }

  const me = auth.kind === "app" ? auth.me : null;
  const ready = me !== null && !me.mustChangePassword;

  return (
    <>
      <header className="app-header">
        <div className="app-header-inner">
          <a href="#/" className="brand">
            <Logo />
            <span className="brand-text">
              <span className="brand-name">vulnora</span>
              <span className="tagline">リポジトリのセキュリティ監査</span>
            </span>
          </a>
          {me && (
            <nav className="header-nav" aria-label="メイン">
              {ready && (
                <>
                  <a href="#/" className="nav-link" aria-current={route.name !== "settings" && route.name !== "help" ? "page" : undefined}>
                    <IconFolder />
                    プロジェクト
                  </a>
                  <a
                    href="#/settings"
                    className="nav-link"
                    data-tour="nav-settings"
                    aria-current={route.name === "settings" ? "page" : undefined}
                  >
                    <IconSettings />
                    設定
                  </a>
                  <a href="#/help" className="nav-link" data-tour="nav-help" aria-current={route.name === "help" ? "page" : undefined}>
                    <IconHelp />
                    使い方
                  </a>
                </>
              )}
              <span className="user-chip" title={me.username}>
                <span className="avatar" aria-hidden="true">
                  {me.username.slice(0, 1).toUpperCase()}
                </span>
                <span className="user-name">{me.username}</span>
                <span className={`role-tag role-${me.role}`}>{roleLabel[me.role]}</span>
              </span>
              <button type="button" className="ghost icon-button" onClick={() => void onLogout()}>
                <IconLogout />
                ログアウト
              </button>
            </nav>
          )}
        </div>
      </header>
      <main className={me ? "app-main" : "app-main is-gate"}>
        {auth.kind === "loading" && <Loading />}
        {auth.kind === "error" && <ErrorBox error={auth.message} />}
        {auth.kind === "login" && <LoginForm onLogin={(m) => setAuth({ kind: "app", me: m })} />}
        {auth.kind === "setup" && <SetupForm code={auth.code} onDone={(m) => setAuth({ kind: "app", me: m })} />}
        {auth.kind === "setupNeeded" && <SetupInstructions />}
        {me?.mustChangePassword && <PasswordChangeRequired onChanged={() => void refresh()} />}
        <MeContext.Provider value={me}>
          {ready && route.name === "projects" && <ProjectList />}
          {ready && route.name === "project" && <ProjectDetail key={route.id} projectId={route.id} />}
          {ready && route.name === "scan" && <Findings key={route.id} scanId={route.id} />}
          {ready && route.name === "settings" && <Settings onAccountChanged={() => void refresh()} />}
          {ready && route.name === "help" && <Help />}
        </MeContext.Provider>
      </main>
    </>
  );
}
