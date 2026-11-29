import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Project } from "./api";
import { ErrorBox, Loading, TargetDay, TargetHelp, When, errorMessage, useRole } from "./common";
import { IconAlert, IconArrow, IconCalendar, IconFolder, IconPlus } from "./icons";
import { Onboarding } from "./Onboarding";
import { TourButton, useTour, type TourStep } from "./Tour";

// プロジェクト一覧のツアー（Issue #209）。画面に無い部品（閲覧者の作成欄など）は飛ばす。
const TOUR: TourStep[] = [
  { target: "create", title: "プロジェクトを作る", body: "監査するシステムごとに1つ作ります。目標日（対応を終えたい日）は任意です。" },
  { target: "onboarding", title: "はじめての監査", body: "最初のレポートまでの手順です。進めると、自動で済みになります。" },
  {
    target: "projects",
    title: "プロジェクトの一覧",
    body: "押すと、取り込み・スキャン・履歴の画面を開きます。目標日を過ぎたものには印が付きます。",
  },
  { target: "nav-help", title: "使い方", body: "作業ごとの手順と、よくある質問があります。ツアーもここから見直せます。" },
  { target: "nav-settings", title: "設定", body: "パスワード、多要素認証、CLI 用の API トークン、AI の接続先を設定します。" },
];

export function ProjectList() {
  const { canEdit } = useRole();
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [name, setName] = useState("");
  const [targetDate, setTargetDate] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [onboardingSettled, setOnboardingSettled] = useState(false);
  const onSettled = useCallback(() => setOnboardingSettled(true), []);
  const tour = useTour("projects", TOUR, "プロジェクト一覧のツアー", projects !== null && onboardingSettled);

  useEffect(() => {
    api
      .listProjects()
      .then((l) => setProjects(l.items))
      .catch((e) => setError(errorMessage(e)));
  }, []);

  async function onCreate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const p = await api.createProject(name.trim(), targetDate);
      location.hash = `#/projects/${p.id}`;
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">Workspace</p>
          <h1>プロジェクト</h1>
          <p className="lead">リポジトリを取り込み、SAST・SCA・IaC・Secrets をまとめてスキャンします。</p>
          <TourButton onClick={tour.start} />
        </div>
        {projects && (
          <p className="page-stat">
            <span className="page-stat-num">{projects.length}</span>
            <span className="page-stat-label">プロジェクト</span>
          </p>
        )}
      </header>
      {canEdit && (
        <form className="create-bar" onSubmit={onCreate} data-tour="create">
          <span className="create-icon" aria-hidden="true">
            <IconPlus />
          </span>
          <label htmlFor="project-name" className="visually-hidden">
            プロジェクト名
          </label>
          <input
            id="project-name"
            className="create-name"
            value={name}
            maxLength={100}
            placeholder="新しいプロジェクト名"
            onChange={(e) => setName(e.target.value)}
          />
          <label htmlFor="project-target" className="create-date-label">
            目標日（任意）
          </label>
          <input id="project-target" type="date" value={targetDate} onChange={(e) => setTargetDate(e.target.value)} />
          <button type="submit" className="primary" disabled={busy || name.trim() === ""}>
            作成
          </button>
        </form>
      )}
      {canEdit && <TargetHelp />}
      {projects && <Onboarding projects={projects} onSettled={onSettled} />}
      <ErrorBox error={error} />
      {projects === null && !error && <Loading />}
      {projects?.length === 0 && (
        <div className="empty" data-tour="projects">
          <span className="empty-icon" aria-hidden="true">
            <IconFolder />
          </span>
          <p>まだプロジェクトがありません。</p>
          {canEdit && <p className="muted small">上の欄に名前を入れて、最初のプロジェクトを作成してください。</p>}
        </div>
      )}
      {projects && projects.length > 0 && (
        <ul className="project-grid" data-tour="projects">
          {projects.map((p) => (
            <li key={p.id}>
              <a href={`#/projects/${p.id}`} className={p.targetOverdue ? "project-card is-overdue" : "project-card"}>
                <span className="project-card-top">
                  <span className="project-mark" aria-hidden="true">
                    {p.name.slice(0, 1).toUpperCase()}
                  </span>
                  {p.targetOverdue && (
                    <span className="pill pill-warn">
                      <IconAlert />
                      目標日を過ぎています
                    </span>
                  )}
                </span>
                <span className="project-name">{p.name}</span>
                <span className="project-meta">
                  <span className="meta-row">
                    <span className="meta-key">
                      <IconCalendar />
                      目標日
                    </span>
                    <TargetDay ymd={p.targetDate} />
                  </span>
                  <span className="meta-row">
                    <span className="meta-key">作成</span>
                    <When iso={p.createdAt} withAbsolute />
                  </span>
                </span>
                <span className="project-open" aria-hidden="true">
                  <IconArrow />
                </span>
              </a>
            </li>
          ))}
        </ul>
      )}
      {tour.node}
    </section>
  );
}
