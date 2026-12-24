"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import houses from "@/data/houses.json";
import year from "@/data/year.json";
import { createWorld, type World } from "@/scene/world";
import { strike } from "./bell-sound";
import { Rope } from "./Rope";
import { CLIENT_HOLES, mix, ROWS, SCENES, SERVER_HOLES, SERVER_STEPS, viewOf } from "./views";

const NAMES = houses.map((h) => h[0] ?? "");
const CAN = houses.map((h) => h[1] ?? "");
const RULES = ["Today", "P-384 certificate", "TLS 1.3 only", "Post-quantum only"];
const TOTAL = NAMES.length;
const quantum = CAN.map((c) => c[3] === "Y"); // these have post-quantum protection to lose
const shut = NAMES.filter((_, i) => !quantum[i]);
const INSCRIPTION = "CURVEFEW · REHEARSED ON NGINX 1.31.11\n26 PROGRAMS · 0 LOCKED OUT · 0 WEAKER";

const list = (names: string[], n: number) =>
  names.length <= n ? names.join(", ") : `${names.slice(0, n).join(", ")} and ${names.length - n} more`;

type Mode = "loading" | "live" | "still";

export function Home() {
  const canvas = useRef<HTMLCanvasElement>(null);
  const main = useRef<HTMLElement>(null);
  const rows = useRef<HTMLUListElement>(null);
  const oldGate = useRef<HTMLSpanElement>(null);
  const newGate = useRef<HTMLSpanElement>(null);
  const world = useRef<World | null>(null);
  const scroll = useRef({ scene: 0, t: 0 });
  const rule = useRef(3);
  const until = useRef(0); // the first bell lights everyone again after a while
  const spin = useRef({ drag: 0, speed: 0.12 });
  const [mode, setMode] = useState<Mode>("loading");
  const [scene, setScene] = useState(0);
  const [chosen, setChosen] = useState(3);
  const [step, setStep] = useState(0);
  const [tip, setTip] = useState<{ x: number; y: number; i: number } | null>(null);
  const [sound, setSound] = useState(false);
  const loud = useRef(false);
  loud.current = sound;

  const ring = useCallback(() => {
    until.current = performance.now() + 6200;
    world.current?.ring();
    if (loud.current) strike();
  }, []);

  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let w: World;
    try {
      w = createWorld(el, TOTAL, year.slice(14), calm);
      if (w.software && !new URLSearchParams(location.search).has("force")) throw new Error("no graphics chip");
    } catch {
      setMode("still");
      return;
    }
    world.current = w;
    setMode("live");
    document.fonts?.load("700 100px Piazzolla").then(
      () => w.engrave(INSCRIPTION),
      () => w.engrave(INSCRIPTION),
    );

    const sections = [...(main.current?.querySelectorAll<HTMLElement>("[data-scene]") ?? [])];
    const serverOpen = SERVER_HOLES.map(Number);
    let last = performance.now();
    let raf = 0;
    let before = -1;
    let shownStep = -1;

    const tick = (now: number) => {
      raf = requestAnimationFrame(tick);
      const dt = (now - last) / 1000;
      last = now;
      // Which scene is in the middle of the screen, and how far through it are we?
      const mid = innerHeight * 0.5;
      let i = 0;
      let t = 0;
      sections.forEach((s, k) => {
        const r = s.getBoundingClientRect();
        if (r.top <= mid || k === 0) {
          i = k;
          t = Math.min(1, Math.max(0, (mid - r.top) / r.height));
        }
      });
      if (i >= sections.length - 1 && t >= 1) return; // the world is scrolled away
      scroll.current = { scene: i, t };
      const phone = w.phone();
      const from = viewOf(i, t, phone);
      const blend = calm ? 0 : Math.min(1, Math.max(0, (t - 0.72) / 0.28));
      const k = blend * blend * (3 - 2 * blend);
      const aim = i + 1 < sections.length ? mix(from, viewOf(i + 1, 0, phone), k) : from;
      w.view = w.view && !calm ? mix(w.view, aim, 1 - Math.exp(-dt * 9)) : aim;
      w.platesAt = phone
        ? { x: 0, y: 0.5, s: Math.min(0.36, (innerWidth / innerHeight) * 0.78) }
        : { x: 0.36, y: 0.02, s: Math.min(0.62, (innerWidth / innerHeight) * 0.34) };
      if (rows.current) {
        const p = w.platesAt;
        rows.current.style.left = `${((p.x + 1) / 2) * innerWidth + p.s * 1.2 * innerHeight * 0.5}px`;
        rows.current.style.top = `${((1 - p.y - p.s * 0.62) / 2) * innerHeight}px`;
        rows.current.style.height = `${p.s * 1.24 * innerHeight * 0.5}px`;
      }

      if (i !== before) {
        setScene(i);
        setTip(null);
        if (before >= 0 && (i === 3 || i === 6) && i > before) {
          w.ring(i === 6 ? 1.2 : 1);
          if (loud.current) strike();
        }
        before = i;
      }
      // Scene 2 closes the server's holes as you scroll.
      const at =
        i < 1
          ? 0
          : i > 1
            ? SERVER_STEPS.length
            : Math.min(SERVER_STEPS.length, Math.floor(Math.max(0, t - 0.2) / 0.16));
      if (at !== shownStep) {
        shownStep = at;
        setStep(at);
      }
      const closed = new Set(SERVER_STEPS.slice(0, at).flatMap((s) => s.close));
      for (let h = 0; h < 20; h++) {
        w.holesA[h] = CLIENT_HOLES[h] ?? 0;
        const goal = closed.has(h) ? 0 : (SERVER_HOLES[h] ?? 0);
        serverOpen[h] = calm ? goal : (serverOpen[h] ?? 0) + (goal - (serverOpen[h] ?? 0)) * Math.min(1, dt * 5);
        w.holesB[h] = serverOpen[h] ?? 0;
      }
      for (let h = 0; h < TOTAL; h++) {
        let dark = 0;
        if (i === 0 && now < until.current && CAN[h]?.[rule.current] !== "Y") dark = 1;
        if (i === 3 && t > 0.12 && t < 0.93 && !quantum[h]) dark = 1;
        w.dark[h] = dark;
        w.ghost[h] = i === 4 && t > 0.3 && t < 0.95 && quantum[h] ? 1 : 0;
      }
      if (!calm) {
        spin.current.speed += (0.12 - spin.current.speed) * Math.min(1, dt * 1.5);
        w.yaw += spin.current.speed * dt;
      }
      w.frame(dt);
      const g = w.gates();
      for (const [el, x] of [
        [oldGate.current, g.xc - g.gx],
        [newGate.current, g.xc + g.gx],
      ] as const) {
        if (!el) continue;
        const [px, py] = w.screen(x, 1.05, g.z);
        el.style.transform = `translate(-50%,-100%) translate(${px}px,${py}px)`;
      }
    };
    raf = requestAnimationFrame(tick);

    const fit = new ResizeObserver(() => w.resize());
    fit.observe(el);
    const point = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") return;
      w.pointer = { x: (e.clientX / innerWidth) * 2 - 1, y: 1 - (e.clientY / innerHeight) * 2 };
      const s = scroll.current.scene;
      const over = s === 0 || s === 3 || s === 4 ? w.houseAt(e.clientX, e.clientY) : -1;
      if (over !== w.pick) {
        w.pick = over;
        setTip(over < 0 ? null : { x: e.clientX, y: e.clientY, i: over });
      }
    };
    // Dragging spins the bell in the last scene.
    let grab: number | null = null;
    const down = (e: PointerEvent) => {
      if (scroll.current.scene === 7 && e.target instanceof HTMLElement && !e.target.closest("a,button"))
        grab = e.clientX;
    };
    const drag = (e: PointerEvent) => {
      if (grab === null) return;
      const d = (e.clientX - grab) * 0.008;
      grab = e.clientX;
      w.yaw -= d;
      spin.current.speed = -d * 40;
    };
    const drop = () => {
      grab = null;
    };
    addEventListener("pointermove", point);
    addEventListener("pointerdown", down);
    addEventListener("pointermove", drag);
    addEventListener("pointerup", drop);
    addEventListener("pointercancel", drop);
    const lost = (e: Event) => {
      e.preventDefault();
      cancelAnimationFrame(raf);
      setMode("still");
    };
    el.addEventListener("webglcontextlost", lost);
    return () => {
      cancelAnimationFrame(raf);
      fit.disconnect();
      removeEventListener("pointermove", point);
      removeEventListener("pointerdown", down);
      removeEventListener("pointermove", drag);
      removeEventListener("pointerup", drop);
      removeEventListener("pointercancel", drop);
      el.removeEventListener("webglcontextlost", lost);
      w.destroy();
      world.current = null;
    };
  }, []);

  const pick = (i: number) => {
    rule.current = i;
    setChosen(i);
    ring();
  };
  const ropeShown = useCallback(() => {
    const { scene: s, t } = scroll.current;
    return s === 0 ? Math.min(1, Math.max(0, (0.72 - t) * 8)) : 0;
  }, []);
  const getWorld = useCallback(() => world.current, []);

  const out = NAMES.filter((_, i) => CAN[i]?.[chosen] !== "Y");

  return (
    <main ref={main} className={`home ${mode}`}>
      <div className="stage" aria-hidden="true">
        <canvas ref={canvas} />
        {mode === "still" && (
          // biome-ignore lint/performance/noImgElement: a full-screen backdrop that is swapped by scene
          <img src={`/stills/${scene + 1}.jpg`} alt="" />
        )}
      </div>
      {mode === "still" && <StillWatcher onScene={setScene} />}
      {mode === "live" && <Rope world={getWorld} active={ropeShown} onRing={ring} />}
      {tip && (
        <p className="tip" style={{ left: tip.x, top: tip.y }}>
          {NAMES[tip.i]}
          {scene === 4 && quantum[tip.i] ? ": weaker" : ""}
        </p>
      )}
      <button
        type="button"
        className="sound"
        aria-pressed={sound}
        onClick={() => {
          setSound(!sound);
          if (!sound) strike(0.6);
        }}
      >
        Bell sound {sound ? "on" : "off"}
      </button>

      <Section i={0}>
        <h1>Retire old encryption without locking anyone out.</h1>
        <p className="lead">
          Each house is a real program, tested against a real server. Pick a rule, pull the rope, and see which go dark.
        </p>
        <fieldset className="rules">
          <legend>Try a rule</legend>
          {RULES.map((r, i) => (
            <button type="button" key={r} aria-pressed={chosen === i} onClick={() => pick(i)}>
              {r}
            </button>
          ))}
        </fieldset>
        <p className="count" aria-live="polite">
          <b>
            {TOTAL - out.length} of {TOTAL}
          </b>
          <span>
            {out.length
              ? `still connect. Locked out: ${list(out, 3)}.`
              : "programs still connect. Nobody is locked out."}
          </span>
        </p>
        <p className="go">
          <a className="button" href="/demo">
            Open the demo
          </a>
          <a href="#agree">See how it works</a>
        </p>
      </Section>

      <Section i={1}>
        <h2>Two computers have to agree</h2>
        <p>
          The brass plate is a program, Node 20. The green plate behind it is your server. Each hole is something they
          can do. Light gets through where the holes line up, and every row needs some light.
        </p>
        <ol className="closing">
          {SERVER_STEPS.map((s, i) => (
            <li key={s.text} data-on={i < step} data-last={i === 2}>
              {s.text}
            </li>
          ))}
        </ol>
      </Section>
      {mode === "live" && (
        <ul className="rows" ref={rows} aria-hidden="true" data-show={scene === 1}>
          {ROWS.map((r, i) => (
            <li key={r} data-out={i === 2 && step > 2}>
              {r}
            </li>
          ))}
        </ul>
      )}

      {mode === "live" && (
        <div className="signs" aria-hidden="true" data-show={scene === 5}>
          <span ref={oldGate}>Old settings</span>
          <span ref={newGate}>New settings</span>
        </div>
      )}

      <Section i={2}>
        <h2>You haven’t met everyone yet</h2>
        <p>
          You can only test the programs you have seen. Some connect once a month, and some are old boxes nobody
          remembers.
        </p>
        <p>
          Each beam of light is one day in a real year of traffic. The taller it is, the more of that day came from
          programs never seen before. The usual formula for guessing this was too low 88% of the time, so Curvefew shows
          you your own track record instead.
        </p>
        <p className="source">
          Data: <a href="https://zenodo.org/records/10608607">CESNET-TLS-Year22</a>, CC BY 4.0. A sample of 32 million
          connections from 2022.
        </p>
      </Section>

      <Section i={3}>
        <h2>So ring the bell on a copy first</h2>
        <p>
          Curvefew remembers what each program can do, then replays it against your own server software with tomorrow’s
          settings. Your real server never changes.
        </p>
        <p>
          Here the rule is post-quantum only. <strong>16 of 26 programs go dark:</strong> {list(shut, 7)}.
        </p>
      </Section>

      <Section i={4}>
        <h2>Now look at the water</h2>
        <p>
          Someone removed one word from the settings file. Every window is lit, the tests pass, and nobody complains.
        </p>
        <p>
          <strong>In the reflection, ten houses are dark.</strong> They still connect, but they lost their protection
          against future quantum computers. Curvefew stops that change before it ships.
        </p>
        <pre>
          <del>ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;</del>
          {"\n"}
          <ins>ssl_ecdh_curve X25519:secp384r1;</ins>
        </pre>
      </Section>

      <Section i={5}>
        <h2>Then give everyone one try</h2>
        <p>
          Some problems only show up live. So each program gets a single try at the new gate, in green. If it doesn’t
          fit, its next connection goes back through the old one.
        </p>
        <p>
          In my test an old program opened 50 connections at the same instant. <strong>One failed, 49 worked.</strong> A
          plain live test would cut off everyone who isn’t ready, for as long as it lasts.
        </p>
      </Section>

      <Section i={6}>
        <h2>And ring it for real</h2>
        <p>
          The same bell, cast in bronze. By now you know who is ready, who needs a message, and which old settings
          nobody uses any more.
        </p>
        <p>
          Its outline is an elliptic curve, <i>y² = x³ − 3x + 24</i>, spun around its axis. P-256, the curve that Chrome
          stops trusting in certificate authorities on 15 March 2027, has the same shape of equation.
        </p>
      </Section>

      <Section i={7}>
        <h2>The proof is cast into the bell</h2>
        <p>
          Every rehearsal can be signed: what was tested, on which server version, and what happened. Anyone can check
          it later without asking you, and a changed letter breaks it.
        </p>
        <p className="spin">Drag to turn the bell.</p>
        <p className="go">
          <a className="button" href="/demo">
            Open the demo
          </a>
        </p>
      </Section>
    </main>
  );
}

function Section({ i, children }: { i: number; children: React.ReactNode }) {
  const s = SCENES[i];
  return (
    <section data-scene={i} id={s?.id} style={{ "--tall": `${s?.tall}svh` } as React.CSSProperties}>
      <div className="panel">{children}</div>
    </section>
  );
}

/** Without WebGL, pictures of each scene change as you scroll. */
function StillWatcher({ onScene }: { onScene: (i: number) => void }) {
  useEffect(() => {
    const seen = new IntersectionObserver(
      (es) => {
        for (const e of es) if (e.isIntersecting) onScene(Number((e.target as HTMLElement).dataset.scene));
      },
      { rootMargin: "-50% 0px -50% 0px" },
    );
    for (const s of document.querySelectorAll("[data-scene]")) seen.observe(s);
    return () => seen.disconnect();
  }, [onScene]);
  return null;
}
