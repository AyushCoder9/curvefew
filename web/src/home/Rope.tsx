"use client";
import { useEffect, useRef } from "react";
import type { World } from "@/scene/world";

const N = 16;
const STRIPES = ["#c8452f", "#f4e9d6", "#1f6f73"];

/** The bell rope: a small chain of points. Pulling the striped grip rings the bell. */
export function Rope({
  world,
  active,
  onRing,
}: {
  world: () => World | null;
  active: () => number;
  onRing: () => void;
}) {
  const path = useRef<SVGPathElement>(null);
  const beam = useRef<SVGPathElement>(null);
  const grip = useRef<SVGGElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const ringing = useRef(onRing);
  ringing.current = onRing;

  useEffect(() => {
    const pts = Array.from({ length: N }, () => ({ x: 0, y: 0, px: 0, py: 0 }));
    let hold: { x: number; y: number; from: number; rang: boolean } | null = null;
    let first = true;
    let raf = 0;
    let last = 0;
    const b = button.current;
    if (!b) return;

    const step = (now: number) => {
      raf = requestAnimationFrame(step);
      const dt = Math.min(0.033, (now - last) / 1000 || 0.016);
      last = now;
      const w = world();
      const show = active();
      if (root.current) {
        root.current.style.opacity = String(show);
        root.current.style.visibility = show < 0.02 ? "hidden" : "visible";
      }
      if (!w?.view || show < 0.02) {
        first = true;
        return;
      }
      const at = w.bell();
      const arm = 4.6 * at.s;
      const a = w.swing();
      const [ax, ay] = w.screen(at.x + Math.cos(a) * arm, at.y + Math.sin(a) * arm, 0);
      const [ex, ey] = w.screen(at.x - Math.cos(a) * arm * 0.55, at.y - Math.sin(a) * arm * 0.55, 0);
      beam.current?.setAttribute("d", `M${ax} ${ay}L${ex} ${ey}`);
      const [, floor] = w.screen(0, 0, 0.5);
      const seg = Math.max(120, floor - ay - 40) / (N - 1);
      if (first) {
        pts.forEach((p, i) => {
          p.x = p.px = ax;
          p.y = p.py = ay + seg * i;
        });
        first = false;
      }
      for (const p of pts) {
        const vx = (p.x - p.px) * 0.985;
        const vy = (p.y - p.py) * 0.985;
        p.px = p.x;
        p.py = p.y;
        p.x += vx;
        p.y += vy + 900 * dt * dt;
      }
      const head = pts[0]!;
      const tail = pts[N - 1]!;
      for (let k = 0; k < 14; k++) {
        head.x = ax;
        head.y = ay;
        if (hold) {
          tail.x = hold.x;
          tail.y = hold.y;
        }
        for (let i = 0; i < N - 1; i++) {
          const p = pts[i]!;
          const q = pts[i + 1]!;
          const dx = q.x - p.x;
          const dy = q.y - p.y;
          const d = Math.hypot(dx, dy) || 1;
          const e = ((d - seg) / d) * 0.5;
          p.x += dx * e;
          p.y += dy * e;
          q.x -= dx * e;
          q.y -= dy * e;
        }
      }
      head.x = ax;
      head.y = ay;
      let d = `M${ax} ${ay}`;
      for (let i = 1; i < N - 1; i++) {
        const p = pts[i]!;
        const q = pts[i + 1]!;
        d += `Q${p.x} ${p.y} ${(p.x + q.x) / 2} ${(p.y + q.y) / 2}`;
      }
      path.current?.setAttribute("d", `${d}L${tail.x} ${tail.y}`);
      const k = pts[N - 3]!;
      const turn = (Math.atan2(tail.y - k.y, tail.x - k.x) * 180) / Math.PI - 90;
      grip.current?.setAttribute("transform", `translate(${tail.x} ${tail.y}) rotate(${turn})`);
      b.style.transform = `translate(${tail.x - 24}px,${tail.y - 18}px)`;
    };
    raf = requestAnimationFrame(step);

    const down = (e: PointerEvent) => {
      b.setPointerCapture(e.pointerId);
      hold = { x: e.clientX, y: e.clientY - 20, from: e.clientY, rang: false };
    };
    const move = (e: PointerEvent) => {
      if (!hold) return;
      hold.x = e.clientX;
      hold.y = e.clientY - 20;
      if (e.clientY - hold.from > 34 && !hold.rang) {
        hold.rang = true;
        ringing.current();
      }
    };
    const up = () => {
      if (hold && !hold.rang) ringing.current();
      hold = null;
    };
    const cancel = () => {
      hold = null;
    };
    const click = (e: MouseEvent) => {
      if (e.detail === 0) ringing.current(); // keyboard
    };
    b.addEventListener("pointerdown", down);
    b.addEventListener("pointermove", move);
    b.addEventListener("pointerup", up);
    b.addEventListener("pointercancel", cancel);
    b.addEventListener("click", click);
    return () => {
      cancelAnimationFrame(raf);
      b.removeEventListener("pointerdown", down);
      b.removeEventListener("pointermove", move);
      b.removeEventListener("pointerup", up);
      b.removeEventListener("pointercancel", cancel);
      b.removeEventListener("click", click);
    };
  }, [world, active]);

  return (
    <div className="rope" ref={root}>
      <svg aria-hidden="true">
        <path ref={beam} stroke="#c9d9cc" strokeWidth="4" strokeLinecap="round" />
        <path ref={path} fill="none" stroke="#d9c7a3" strokeWidth="2.2" />
        <g ref={grip}>
          {Array.from({ length: 9 }, (_, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: fixed order, no state
            <path key={i} d={`M-7 ${i * 6}q7 5 14 0v6.4q-7 5-14 0Z`} fill={STRIPES[i % 3]} />
          ))}
          <path d="M0 60v18" stroke="#d9c7a3" strokeWidth="2.4" />
        </g>
      </svg>
      <button type="button" ref={button} aria-label="Pull the rope to ring the bell">
        <span>Pull</span>
      </button>
    </div>
  );
}
