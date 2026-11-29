import { Fragment, useCallback, useEffect, useState } from "react";
import { api, type DataItem, type DataStatus } from "./api";
import { ErrorBox, Loading, errorMessage } from "./common";
import { formatDate } from "./format";

// update-db で取得したデータの古さの表示（Issue #218）。表示のために外部とは通信しない（サーバーは手元のファイルと Docker を見るだけ）。

const DAY_MS = 24 * 60 * 60 * 1000;

// itemText は、データ1つの状態を文にする。
export function itemText(it: DataItem, now: number = Date.now()): string {
  if (it.state === "missing" || !it.fetchedAt) return "未取得";
  const days = Math.max(0, Math.floor((now - Date.parse(it.fetchedAt)) / DAY_MS));
  return `${formatDate(it.fetchedAt)} に取得（${days === 0 ? "きょう" : `${days}日前`}）`;
}

function imagesText(images: DataStatus["images"]): string {
  switch (images) {
    case "ok":
      return "そろっています";
    case "missing":
      return "足りないイメージがあります";
    default:
      return "確かめられませんでした（Docker が動いているか確かめてください）";
  }
}

function useDataStatus() {
  const [status, setStatus] = useState<DataStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    api
      .getDataStatus()
      .then(setStatus)
      .catch((e) => setError(errorMessage(e)));
  }, []);
  useEffect(reload, [reload]);
  return { status, error, reload };
}

function UpdateHint() {
  return (
    <>
      <code>vulnora update-db</code>（Docker では <code>docker compose -f infra/compose.yaml run --rm vulnora update-db</code>
      ）を実行してください。サーバーで動かしているときは、サーバーの管理者に頼んでください。
    </>
  );
}

// DataStatusSection は設定画面の囲み。取得日時と古さを、だれにでも見せる。
// 更新は、①②とも CLI の update-db で行う（Issue #244。画面からは実行しない）。
export function DataStatusSection() {
  const { status, error } = useDataStatus();
  if (!status) {
    return (
      <section className="panel">
        <h2>スキャンのデータ（update-db）</h2>
        <ErrorBox error={error} />
        {!error && <Loading />}
      </section>
    );
  }
  const rows: [string, DataItem][] = [
    ["Trivy の脆弱性 DB", status.trivyDb],
    ["EPSS", status.epss],
    ["KEV", status.kev],
  ];
  return (
    <section className="panel">
      <h2>スキャンのデータ（update-db）</h2>
      <p className="muted small">
        スキャンツールのイメージ、依存ライブラリの脆弱性 DB、EPSS と KEV のデータは、<code>update-db</code>{" "}
        を実行したときにだけ取得します。取得から {status.staleAfterDays} 日を超えたら古いとみなします。
      </p>
      <dl className="intel-status">
        {rows.map(([label, it]) => (
          <Fragment key={label}>
            <dt>{label}</dt>
            <dd className={it.state === "ok" ? undefined : "warn"}>
              {itemText(it)}
              {it.state === "stale" && "。古くなっています"}
            </dd>
          </Fragment>
        ))}
        <dt>スキャンツールのイメージ</dt>
        <dd className={status.images === "missing" ? "warn" : undefined}>{imagesText(status.images)}</dd>
      </dl>
      {status.needsUpdate && (
        <p className="warn small" role="status">
          取得していないか、古いデータがあります。
          <UpdateHint />
        </p>
      )}
    </section>
  );
}

// StaleDataWarning は、プロジェクトの画面でスキャンの前に出す警告。データが新しければ何も出さない。
export function StaleDataWarning() {
  const { status } = useDataStatus();
  if (!status?.needsUpdate) return null;
  return (
    <p className="warn small" role="status">
      スキャンに使うデータを取得していないか、取得から {status.staleAfterDays}{" "}
      日を超えています。新しく公開された脆弱性を見逃すことがあります。
      <UpdateHint />
      詳しくは設定画面の「スキャンのデータ」を見てください。
    </p>
  );
}
