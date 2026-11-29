import { useEffect, useState } from "react";

// 長い画面の目次（Issue #108。プロジェクト詳細で使う。設定は #230 で、選んだ項目だけを出す形に変えた）。
// 項目の id は、画面の中の囲み（.toc-anchor）の id。subs は、その中の見出し（h2 の文字）で、押すとその見出しへ移る。
export type TocEntry = { id: string; label: string; subs?: string[] };

// jumpTo は、囲み（と、その中の見出し）までスクロールし、見出しにフォーカスを移す（キーボードと読み上げのため）。
// URL のハッシュは画面の切り替えに使っているので、アンカーのリンクにはしない。
export function jumpTo(id: string, heading?: string) {
  const box = document.getElementById(id);
  if (!box) return;
  const h2s = Array.from(box.querySelectorAll("h2"));
  const target = (heading ? h2s.find((h) => h.textContent?.trim() === heading) : h2s[0]) ?? box;
  const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  target.scrollIntoView?.({ behavior: reduce ? "auto" : "smooth", block: "start" });
  target.setAttribute("tabindex", "-1");
  target.focus({ preventScroll: true });
}

// tourId は、画面のツアー（Tour.tsx）で指すときの名前。
export function Toc({ entries, label, tourId }: { entries: TocEntry[]; label: string; tourId?: string }) {
  const [active, setActive] = useState(entries[0]?.id ?? "");

  // 画面の上のほうにある囲みを、いま読んでいる項目として強調する。
  useEffect(() => {
    let frame = 0;
    const onScroll = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        let current = entries[0]?.id ?? "";
        for (const e of entries) {
          const el = document.getElementById(e.id);
          if (el && el.getBoundingClientRect().top <= 140) current = e.id;
        }
        // 一番下まで来たら、最後の項目にする（短い項目が上まで来られないため）。
        if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4)
          current = entries[entries.length - 1]?.id ?? current;
        setActive(current);
      });
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("scroll", onScroll);
    };
  }, [entries]);

  return (
    <nav className="toc" aria-label={label} data-tour={tourId}>
      <p className="toc-title">目次</p>
      <ol>
        {entries.map((e) => (
          <li key={e.id}>
            <button
              type="button"
              className={active === e.id ? "toc-link is-active" : "toc-link"}
              aria-current={active === e.id ? "location" : undefined}
              onClick={() => jumpTo(e.id)}
            >
              {e.label}
            </button>
            {e.subs && (
              <ol className="toc-subs">
                {e.subs.map((s) => (
                  <li key={s}>
                    <button type="button" className="toc-link toc-sub" onClick={() => jumpTo(e.id, s)}>
                      {s}
                    </button>
                  </li>
                ))}
              </ol>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}
