import { useEffect, useState } from "react";
import { api, type Project } from "./api";
import { useRole } from "./common";
import { FLAG_EXPORTED, FLAG_ONBOARDING_DISMISSED, FLAG_VIEWED_FINDINGS, readFlag, writeFlag } from "./prefs";

// はじめての監査のチェックリスト（Issue #209）。プロジェクト一覧の上に出す。
// 作成・取り込み・スキャンは、サーバーのデータ（新しいプロジェクト数件）で済みにする。
// 結果を開いた・レポートを出したは、サーバーに記録が無いので、ブラウザに置いた印で済みにする（prefs.ts）。
// 取り込みとスキャンができるメンバー以上にだけ出す。閉じたら出さない（使い方のページから戻せる）。

// サーバーに問い合わせるプロジェクトの数。プロジェクトが多くても、問い合わせを増やさない。
const PROBE = 5;

type Progress = { uploadedProjectId: number | null; scannedProjectId: number | null; scanId: number | null };

async function probe(projects: Project[]): Promise<Progress> {
  const recent = [...projects].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, PROBE);
  const results = await Promise.all(
    recent.map(async (p) => {
      const [u, s] = await Promise.all([api.listUploads(p.id), api.listScans(p.id)]);
      const done = s.items.find((x) => x.status === "succeeded" || x.status === "partial");
      return { id: p.id, uploaded: u.total > 0 || u.items.length > 0, scanId: done?.id ?? null };
    }),
  );
  const scanned = results.find((r) => r.scanId !== null);
  return {
    uploadedProjectId: results.find((r) => r.uploaded)?.id ?? null,
    scannedProjectId: scanned?.id ?? null,
    scanId: scanned?.scanId ?? null,
  };
}

type Step = { title: string; detail: string; done: boolean; href?: string; action?: string };

// onSettled は、出すかどうかと進み具合が決まったら呼ぶ（ツアーを、チェックリストが出てから始めるため）。
export function Onboarding({ projects, onSettled }: { projects: Project[]; onSettled: () => void }) {
  const { me, canEdit } = useRole();
  const userId = me?.id ?? 0;
  const [dismissed, setDismissed] = useState(() => readFlag(userId, FLAG_ONBOARDING_DISMISSED));
  const [progress, setProgress] = useState<Progress | null>(null);

  const hidden = !canEdit || dismissed;
  useEffect(() => {
    if (hidden || progress !== null) onSettled();
  }, [hidden, progress, onSettled]);

  useEffect(() => {
    if (!canEdit || dismissed) return;
    let alive = true;
    probe(projects)
      .then((p) => alive && setProgress(p))
      // 進み具合が分からなくても、チェックリストは出す（済みの印が付かないだけ）。
      .catch(() => alive && setProgress({ uploadedProjectId: null, scannedProjectId: null, scanId: null }));
    return () => {
      alive = false;
    };
  }, [projects, canEdit, dismissed]);

  if (!canEdit || dismissed || progress === null) return null;

  const newest = [...projects].sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
  const projectHref = (id: number | null | undefined) => (id ? `#/projects/${id}` : undefined);
  const scanHref = progress.scanId ? `#/scans/${progress.scanId}` : undefined;

  const steps: Step[] = [
    {
      title: "プロジェクトを作る",
      detail: "監査するシステムごとに1つ作ります。上の欄に名前を入れて「作成」を押します。",
      done: projects.length > 0,
    },
    {
      title: "コードを取り込む",
      detail: "プロジェクトの「アップロード」で .zip / .tar.gz を選ぶか、表示されるコマンドで送ります。",
      done: progress.uploadedProjectId !== null,
      href: projectHref(newest?.id),
      action: "プロジェクトを開く",
    },
    {
      title: "スキャンする",
      detail: "「スキャン」を押すと、4つのツールをネットワークを切ったコンテナで動かします。",
      done: progress.scannedProjectId !== null,
      href: projectHref(progress.uploadedProjectId ?? newest?.id),
      action: "プロジェクトを開く",
    },
    {
      title: "結果を P0 から確かめる",
      detail: "スキャン履歴から検出結果を開き、優先度の高いものから詳細を読みます。",
      done: readFlag(userId, FLAG_VIEWED_FINDINGS),
      href: scanHref,
      action: "検出結果を開く",
    },
    {
      title: "レポートを出す",
      detail: "検出結果の画面の右上で、Markdown か PDF のレポートを保存します。",
      done: readFlag(userId, FLAG_EXPORTED),
      href: scanHref,
      action: "検出結果を開く",
    },
  ];
  const doneCount = steps.filter((s) => s.done).length;
  const current = steps.findIndex((s) => !s.done);

  function dismiss() {
    writeFlag(userId, FLAG_ONBOARDING_DISMISSED, true);
    setDismissed(true);
  }

  return (
    <section className="onboarding" aria-labelledby="onboarding-title" data-tour="onboarding">
      <div className="onboarding-head">
        <div>
          <p className="eyebrow">Getting started</p>
          <h2 id="onboarding-title">はじめての監査</h2>
          <p className="muted small">
            {doneCount === steps.length ? "すべて済みました。おつかれさまでした。" : "この順に進めると、最初のレポートまでたどり着けます。"}
          </p>
        </div>
        <div className="onboarding-tools">
          <button type="button" className="link" onClick={dismiss}>
            閉じる
          </button>
        </div>
      </div>
      <div
        className="onboarding-bar"
        role="progressbar"
        aria-label="進み具合"
        aria-valuemin={0}
        aria-valuemax={steps.length}
        aria-valuenow={doneCount}
      >
        <span style={{ width: `${(doneCount / steps.length) * 100}%` }} />
      </div>
      <ol className="onboarding-steps">
        {steps.map((s, i) => (
          <li key={s.title} className={s.done ? "is-done" : i === current ? "is-current" : undefined}>
            <span className="onboarding-mark" aria-hidden="true">
              {s.done ? "✓" : i + 1}
            </span>
            <span className="onboarding-text">
              <span className="onboarding-title">
                {s.title}
                <span className="visually-hidden">{s.done ? "（済み）" : "（まだ）"}</span>
              </span>
              <span className="onboarding-detail">{s.detail}</span>
              {i === current && s.href && s.action && (
                <a className="onboarding-link" href={s.href}>
                  {s.action} →
                </a>
              )}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}
