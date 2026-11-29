import { useCallback, useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useRole } from "./common";
import { readFlag, tourFlag, writeFlag, type TourName } from "./prefs";

// 画面のツアー（Issue #209）。画面の部品を順に強調し、吹き出しで説明する。
// 指す部品には data-tour="<名前>" を付ける。画面に無い部品（ロールで出ないものなど）は飛ばす。
// 初めてその画面を開いたときに1回だけ出し、閉じたら（最後まで見ても、途中で閉じても）出さない。
// 画面の「ツアー」ボタンと、使い方のページからもう一度見られる。

export type TourStep = { target: string; title: string; body: ReactNode };

type Rect = { top: number; left: number; width: number; height: number };

const PAD = 6;
const GAP = 12;
const MARGIN = 16;

function findTarget(target: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-tour="${target}"]`);
}

function measure(el: HTMLElement): Rect {
  const r = el.getBoundingClientRect();
  return { top: r.top - PAD, left: r.left - PAD, width: r.width + PAD * 2, height: r.height + PAD * 2 };
}

export function Tour({ steps, label, onClose }: { steps: TourStep[]; label: string; onClose: () => void }) {
  // 開いたときに画面にある部品だけを案内する。
  const [shown] = useState(() => steps.filter((s) => findTarget(s.target) !== null));
  const [index, setIndex] = useState(0);
  const [rect, setRect] = useState<Rect | null>(null);
  const nextRef = useRef<HTMLButtonElement>(null);
  const step = shown[index];

  useEffect(() => {
    if (shown.length === 0) onClose();
  }, [shown, onClose]);

  // 部品が見える位置までスクロールし、位置を測る。スクロールや大きさの変化で測り直す。
  useLayoutEffect(() => {
    if (!step) return;
    const el = findTarget(step.target);
    if (!el) {
      setRect(null);
      return;
    }
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    el.scrollIntoView?.({ behavior: reduce ? "auto" : "smooth", block: "center" });
    let frame = 0;
    const update = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => setRect(measure(el)));
    };
    setRect(measure(el));
    window.addEventListener("scroll", update, { passive: true, capture: true });
    window.addEventListener("resize", update);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("scroll", update, { capture: true });
      window.removeEventListener("resize", update);
    };
  }, [step]);

  // 手順が変わるたびに「次へ」にフォーカスを移す（キーボードと読み上げのため）。
  useEffect(() => {
    if (step) nextRef.current?.focus({ preventScroll: true });
  }, [step]);

  const last = index === shown.length - 1;
  const next = useCallback(() => (last ? onClose() : setIndex((i) => i + 1)), [last, onClose]);
  const prev = useCallback(() => setIndex((i) => Math.max(0, i - 1)), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      else if (e.key === "ArrowRight") next();
      else if (e.key === "ArrowLeft") prev();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [next, prev, onClose]);

  if (!step) return null;

  // 吹き出しは、部品の下に置けなければ上に置く。横は画面からはみ出さないようにする。
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const width = Math.min(360, vw - MARGIN * 2);
  let style: CSSProperties = { width, left: MARGIN, top: MARGIN };
  if (rect) {
    const left = Math.min(Math.max(rect.left, MARGIN), vw - width - MARGIN);
    const below = rect.top + rect.height + GAP;
    style =
      vh - below >= 200 || rect.top < 200 ? { width, left, top: Math.min(below, vh - 200) } : { width, left, bottom: vh - rect.top + GAP };
  }

  return createPortal(
    <div className="tour-layer">
      {/* 背景を押しても閉じない（読んでいる途中で閉じないように）。閉じるのはボタンか Esc。 */}
      <div className="tour-backdrop" aria-hidden="true" />
      {rect && (
        <div className="tour-spot" style={{ top: rect.top, left: rect.left, width: rect.width, height: rect.height }} aria-hidden="true" />
      )}
      <div className="tour-pop" role="dialog" aria-modal="true" aria-label={label} aria-describedby="tour-body" style={style}>
        <p className="tour-count">
          {index + 1} / {shown.length}
        </p>
        <h2 className="tour-title">{step.title}</h2>
        <div id="tour-body" className="tour-body">
          {step.body}
        </div>
        <div className="tour-actions">
          <button type="button" className="link" onClick={onClose}>
            ツアーを閉じる
          </button>
          <span className="tour-nav">
            {index > 0 && (
              <button type="button" onClick={prev}>
                戻る
              </button>
            )}
            <button type="button" className="primary" ref={nextRef} onClick={next}>
              {last ? "終わる" : "次へ"}
            </button>
          </span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

// useTour は、画面のツアーを、初めて開いたときに1回だけ出す。ready は、指す部品が画面に出そろったら true にする。
export function useTour(name: TourName, steps: TourStep[], label: string, ready: boolean) {
  const { me } = useRole();
  const userId = me?.id ?? 0;
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (ready && userId > 0 && !readFlag(userId, tourFlag(name))) setOpen(true);
  }, [ready, userId, name]);

  const close = useCallback(() => {
    if (userId > 0) writeFlag(userId, tourFlag(name), true);
    setOpen(false);
  }, [userId, name]);

  const node = open ? <Tour steps={steps} label={label} onClose={close} /> : null;
  return { start: () => setOpen(true), node };
}

// TourButton は、画面の見出しの横に置く「ツアー」ボタン。
export function TourButton({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" className="tour-button" onClick={onClick}>
      <span className="tour-button-mark" aria-hidden="true">
        ?
      </span>
      この画面のツアー
    </button>
  );
}
