import { PRIORITIES, type Counts } from "./api";
import { toggle } from "./format";

type Priority = (typeof PRIORITIES)[number];

// priorityHint は、優先度ごとに入る検出の目安（優先度の決め方の要約）。
export const priorityHint: Record<Priority, string> = {
  0: "Critical・Secrets・KEV",
  1: "High",
  2: "Medium",
  3: "Low・Info",
};

function countOf(c: Counts, p: Priority): number {
  return [c.p0, c.p1, c.p2, c.p3][p] ?? 0;
}

// PriorityBar は、優先度ごとの件数の割合を1本の積み上げバーで示す。
// 幅は SVG の属性で決める（CSP の style-src 'self' のもとでインラインの style 属性を使わないため）。
// 色だけに頼らないよう、読み上げ用の説明を付け、件数は隣に文字でも出す。
export function PriorityBar({ counts, large = false }: { counts: Counts; large?: boolean }) {
  const total = PRIORITIES.reduce<number>((n, p) => n + countOf(counts, p), 0);
  const label = `優先度の内訳: ${PRIORITIES.map((p) => `P${p} ${countOf(counts, p)}件`).join("、")}`;
  let x = 0;
  return (
    <svg className={large ? "prio-bar large" : "prio-bar"} viewBox="0 0 100 4" preserveAspectRatio="none" role="img" aria-label={label}>
      <rect className="prio-bar-track" x="0" y="0" width="100" height="4" />
      {total > 0 &&
        PRIORITIES.map((p) => {
          const w = (countOf(counts, p) / total) * 100;
          const r = <rect key={p} className={`prio-fill-${p}`} x={x} y="0" width={w} height="4" />;
          x += w;
          return r;
        })}
    </svg>
  );
}

// PriorityTiles は、優先度ごとの件数を大きな数字で並べる。onSelect を渡すと、押して絞り込めるボタンになる。
// 押すたびに、その優先度を選択に加える・外す（絞り込みの「優先度」と同じ状態。Issue #116）。
export function PriorityTiles({
  counts,
  selected = [],
  onSelect,
}: {
  counts: Counts;
  selected?: number[];
  onSelect?: (p: number[]) => void;
}) {
  return (
    <div className="prio-tiles" data-tour="priorities">
      {PRIORITIES.map((p) => {
        const n = countOf(counts, p);
        const on = selected.includes(p);
        const body = (
          <>
            <span className="tile-label">
              <span className={`prio prio-${p}`}>P{p}</span>
              <span className="tile-hint">{priorityHint[p]}</span>
            </span>
            <span className="tile-count">{n.toLocaleString()}</span>
          </>
        );
        const cls = `prio-tile tile-${p}${n === 0 ? " is-zero" : ""}${on ? " is-selected" : ""}`;
        if (!onSelect) {
          return (
            <div key={p} className={cls}>
              {body}
            </div>
          );
        }
        return (
          <button
            key={p}
            type="button"
            className={cls}
            aria-pressed={on}
            title={on ? `P${p} の絞り込みを外す` : `P${p} で絞り込む`}
            onClick={() => onSelect(toggle(selected, p, PRIORITIES))}
          >
            {body}
          </button>
        );
      })}
    </div>
  );
}
