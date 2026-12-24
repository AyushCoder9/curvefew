"use client";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Scroll } from "@/ui/Scroll";
import { Comment } from "./Comment";
import { type Call, type Envelope, type Program, type PublicKey, type Report, type Row, useEngine } from "./engine";
import { Key, Pane, Street } from "./Street";
import { RECIPES, SSH_RECIPES, SSH_TODAY, TODAY, WORD } from "./settings";
import { Attack, Fill, Ring, You } from "./stations";
import { isQuantum, say, sayChange } from "./words";

const STATIONS = [
  { id: "rehearse", name: "Rehearse a change" },
  { id: "quiet-loss", name: "The quiet loss" },
  { id: "strict", name: "How strict can you go?" },
  { id: "you", name: "Would you get in?" },
  { id: "fill", name: "Fill the town" },
  { id: "missing", name: "Who’s missing?" },
  { id: "ring", name: "Ring it" },
  { id: "prove", name: "Prove it" },
  { id: "attack", name: "Attack it" },
] as const;
type Station = (typeof STATIONS)[number]["id"];

export function Demo() {
  const { call, state } = useEngine();
  const [at, setAt] = useState<Station>("rehearse");
  const [after, setAfter] = useState(RECIPES[0]?.text ?? TODAY);
  const [sshAfter, setSshAfter] = useState(SSH_RECIPES[0]?.text ?? SSH_TODAY);
  const [server, setServer] = useState<Server>("nginx");
  const [programs, setPrograms] = useState<Program[]>([]);
  const head = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const read = () => {
      const h = location.hash.slice(1);
      setAt(STATIONS.find((s) => s.id === h)?.id ?? "rehearse");
    };
    read();
    addEventListener("hashchange", read);
    return () => removeEventListener("hashchange", read);
  }, []);
  useEffect(() => {
    call("programs", null).then(setPrograms, () => {});
  }, [call]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the station changes
  useEffect(() => {
    const list = head.current?.querySelector("ol");
    const now = list?.querySelector<HTMLElement>("[aria-current]");
    if (list && now) list.scrollTo({ left: now.offsetLeft - 20 });
  }, [at]);

  const place = STATIONS.findIndex((s) => s.id === at);
  const following = STATIONS[place + 1];

  return (
    <div className="demo" ref={head}>
      <nav className="stations" aria-label="Demo stations">
        <ol>
          {STATIONS.map((s) => (
            <li key={s.id}>
              <a href={`#${s.id}`} aria-current={at === s.id ? "step" : undefined}>
                {s.name}
              </a>
            </li>
          ))}
        </ol>
        <p>
          {state === "ready" && "The engine is running in this tab. Nothing you type leaves it."}
          {state === "loading" && "Loading the engine (2 MB)…"}
          {state === "failed" && "The engine couldn’t start. This demo needs WebAssembly."}
        </p>
      </nav>
      <main id="content" className="station" key={at}>
        {at === "rehearse" && (
          <Rehearse
            key={server}
            call={call}
            server={server}
            setServer={setServer}
            after={server === "ssh" ? sshAfter : after}
            setAfter={server === "ssh" ? setSshAfter : setAfter}
            programs={programs}
          />
        )}
        {at === "quiet-loss" && <QuietLoss call={call} />}
        {at === "strict" && <Strictest call={call} />}
        {at === "you" && <You />}
        {at === "fill" && <Fill call={call} />}
        {at === "missing" && <Missing />}
        {at === "ring" && <Ring call={call} />}
        {at === "prove" && <Prove call={call} after={after} />}
        {at === "attack" && <Attack call={call} />}
        {following && (
          <p className="next">
            <a href={`#${following.id}`}>Next: {following.name}</a>
          </p>
        )}
      </main>
    </div>
  );
}

type Server = "nginx" | "ssh";
type Rehearsal = { report: Report; comment: string; unused: { kind: string; value: string }[] | null };

function useRehearsal(call: Call, before: string, after: string, server: Server = "nginx") {
  const [result, setResult] = useState<Rehearsal | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => {
      call(server === "ssh" ? "ssh" : "rehearse", { before, after }).then(
        (r) => {
          if (!live) return;
          setResult(r);
          setError("");
        },
        (e: Error) => live && setError(e.message),
      );
    }, 120);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [call, before, after, server]);
  return { result, error };
}

function Rehearse({
  call,
  server,
  setServer,
  after,
  setAfter,
  programs,
}: {
  call: Call;
  server: Server;
  setServer: (s: Server) => void;
  after: string;
  setAfter: (s: string) => void;
  programs: Program[];
}) {
  const ssh = server === "ssh";
  const today = ssh ? SSH_TODAY : TODAY;
  const { result, error } = useRehearsal(call, today, after, server);
  const [picked, setPicked] = useState<string>();
  const [real, setReal] = useState<{ asked: number; agreed: number; ms: number } | "busy" | null>(null);
  const report = result?.report;
  const row =
    report?.rows.find((r) => r.name === picked) ??
    report?.rows.find((r) => r.kind === "locked-out" || r.kind === "weaker");
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new file makes the old answer stale
  useEffect(() => setReal(null), [after]);
  const ask = () => {
    setReal("busy");
    call("confirm", { before: TODAY, after }).then(setReal, () => setReal(null));
  };
  const hit = report?.rows.filter((r) => r.kind !== "fine" && r.kind !== "still-out") ?? [];

  return (
    <>
      <h1 aria-live="polite">{report?.headline ?? "Rehearsing…"}</h1>
      <p className="sub">
        This is tomorrow’s {ssh ? "SSH" : ""} settings file for a made-up shop. Change it, and {ssh ? 47 : 26} real
        programs try to connect.
      </p>
      <fieldset className="which">
        <legend>Server</legend>
        {(["nginx", "ssh"] as const).map((s) => (
          <label key={s}>
            <input type="radio" name="server" checked={server === s} onChange={() => setServer(s)} />
            {s === "ssh" ? "SSH (OpenSSH)" : "Web (nginx)"}
          </label>
        ))}
      </fieldset>
      <div className="bench">
        <section aria-label="Settings">
          <div className="recipes">
            {(ssh ? SSH_RECIPES : RECIPES).map((r) => (
              <button type="button" key={r.name} aria-pressed={after === r.text} onClick={() => setAfter(r.text)}>
                {r.name}
              </button>
            ))}
            <button type="button" aria-pressed={after === today} onClick={() => setAfter(today)}>
              Today’s file
            </button>
          </div>
          <Editor
            value={after}
            onChange={setAfter}
            notes={report?.notes ?? []}
            label={ssh ? "Tomorrow’s sshd_config" : "Tomorrow’s nginx settings"}
          />
          {error && (
            <p className="problem" role="alert">
              {error}
            </p>
          )}
          {!error &&
            report?.notes?.map((n) => (
              <p className="problem" key={n.text}>
                <strong>Line {n.line}.</strong> {n.text}
              </p>
            ))}
        </section>
        <section aria-label="Result">
          {report && (
            <>
              <Street rows={report.rows} picked={row?.name} onPick={(r) => setPicked(r.name)} />
              <Key counts={report.counts} />
              <Detail row={row} program={programs.find((p) => p.name === row?.name)} />
            </>
          )}
        </section>
      </div>
      {ssh ? (
        <p className="fine-print">
          The predictions follow OpenSSH 10.3 and matched it in every random test on my machine. This tab has no SSH
          server to ask. The command line starts a real one.
        </p>
      ) : (
        <>
          <div className="real">
            <button type="button" className="button" onClick={ask} disabled={real === "busy" || !!error}>
              {real === "busy" ? "Asking…" : "Ask a real server"}
            </button>
            <p aria-live="polite">
              {real && real !== "busy" ? (
                <>
                  <strong>
                    {real.agreed} of {real.asked} answers match.
                  </strong>{" "}
                  A real TLS server inside this tab just answered {real.asked} handshakes in{" "}
                  {(real.ms / 1000).toFixed(1)} seconds.
                </>
              ) : (
                "The answers above are quick predictions. Check them against a real TLS server that runs inside this tab."
              )}
            </p>
          </div>
          <p className="fine-print">
            The predictions follow nginx 1.31 and matched it in 144,000 random tests on my machine. The server in this
            tab is Go’s, so this check compares Go’s rules with Go’s server.
          </p>
        </>
      )}
      {hit.length > 0 && <Affected rows={hit} />}
      {result?.unused && result.unused.length > 0 && !error && (
        <p className="unused">
          <strong>{result.unused.length} settings are used by nobody here.</strong> Each could be switched off without
          changing anything for these 26 programs. For example:{" "}
          {result.unused
            .slice(0, 4)
            .map((u) => u.value)
            .join(", ")}
          .
        </p>
      )}
    </>
  );
}

function Editor({
  value,
  onChange,
  notes,
  label,
}: {
  value: string;
  onChange: (s: string) => void;
  notes: { line: number }[];
  label: string;
}) {
  const id = useId();
  const lines = value.split("\n").length;
  const gutter = useRef<HTMLDivElement>(null);
  const flagged = new Set(notes.map((n) => n.line));
  return (
    <div className="editor">
      <label htmlFor={id}>{label}</label>
      <div>
        <div className="gutter" ref={gutter} aria-hidden="true">
          {Array.from({ length: lines }, (_, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: fixed order, no state
            <span key={i} data-flag={flagged.has(i + 1)}>
              {i + 1}
            </span>
          ))}
        </div>
        <textarea
          id={id}
          value={value}
          rows={Math.min(18, Math.max(13, lines))}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          wrap="off"
          onChange={(e) => onChange(e.target.value)}
          onScroll={(e) => {
            if (gutter.current) gutter.current.style.transform = `translateY(${-e.currentTarget.scrollTop}px)`;
          }}
        />
      </div>
    </div>
  );
}

function Detail({ row, program }: { row?: Row; program?: Program }) {
  if (!row) return <p className="detail">Pick a house to see what that program can do.</p>;
  const changed = row.kind !== "fine";
  return (
    <div className="detail" aria-live="polite">
      <h2>
        <Pane kind={row.kind} />
        {row.name}
      </h2>
      <dl>
        <div>
          <dt>Today</dt>
          <dd>{say(row.before)}</dd>
        </div>
        <div>
          <dt>Tomorrow</dt>
          <dd>
            {say(row.after)}
            {row.after.ok && isQuantum(row.after) ? " (post-quantum)" : ""}
          </dd>
        </div>
      </dl>
      {row.reason && <p>{row.reason}</p>}
      {row.kind === "weaker" && <p>To fix it, undo the part of the change that caused this.</p>}
      {row.fix && row.fix.length > 0 && (
        <p>
          <strong>Smallest fix for you:</strong> {row.fix.map(sayChange).join(", and ")}.
        </p>
      )}
      {row.advice && (
        <p>
          <strong>Fix for its owner:</strong> {row.advice}
        </p>
      )}
      {!changed && <p>Nothing changes for this program.</p>}
      {program && (
        <details>
          <summary>What it offers</summary>
          <p>
            <b>Versions</b> {program.versions.join(", ")}
          </p>
          <p>
            <b>Key exchange</b> {program.groups.join(", ")}
          </p>
          <p>
            <b>Signatures</b> {program.signatures.slice(0, 9).join(", ")}
            {program.signatures.length > 9 ? ` and ${program.signatures.length - 9} more` : ""}
          </p>
          <p>
            <b>Ciphers</b> {program.ciphers.slice(0, 6).join(", ")}
            {program.ciphers.length > 6 ? ` and ${program.ciphers.length - 6} more` : ""}
          </p>
        </details>
      )}
    </div>
  );
}

function Affected({ rows }: { rows: Row[] }) {
  return (
    <>
      <h2>Programs that would notice, or should</h2>
      <Scroll label="Programs that change">
        <table>
          <thead>
            <tr>
              <th scope="col">Program</th>
              <th scope="col">Today</th>
              <th scope="col">Tomorrow</th>
              <th scope="col">Smallest fix</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.name}>
                <th scope="row">{r.name}</th>
                <td>{say(r.before)}</td>
                <td>
                  <Pane kind={r.kind} /> {say(r.after)}
                </td>
                <td>
                  {r.fix?.length
                    ? r.fix.map(sayChange).join(", and ")
                    : r.kind === "weaker"
                      ? "undo the change"
                      : "none needed"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Scroll>
    </>
  );
}

function QuietLoss({ call }: { call: Call }) {
  const [gone, setGone] = useState(false);
  const after = gone ? TODAY.replace(WORD, "") : TODAY;
  const { result } = useRehearsal(call, TODAY, after);
  const report = result?.report;
  const blocked = gone && !!report?.blocked;
  return (
    <>
      <h1>{gone ? "Everything still works. That’s the problem." : "Delete one word and see what complains"}</h1>
      <p className="sub">
        A teammate, or an AI assistant, tidies a settings file. Click the highlighted word to remove it from the pull
        request.
      </p>
      <div className="pull">
        <pre>
          <span className="same">{"    ssl_protocols  TLSv1.2 TLSv1.3;\n"}</span>
          {gone && <span className="minus">{`  - ssl_ecdh_curve ${WORD}X25519:secp384r1;\n`}</span>}
          {gone ? (
            <span className="plus">{"  + ssl_ecdh_curve X25519:secp384r1;\n"}</span>
          ) : (
            <span className="same">
              {"    ssl_ecdh_curve "}
              <button type="button" onClick={() => setGone(true)}>
                {WORD}
              </button>
              {"X25519:secp384r1;\n"}
            </span>
          )}
        </pre>
        <ul className="checks" aria-live="polite">
          <li data-ok="true">
            <b>nginx -t</b> The file is valid
          </li>
          <li data-ok="true">
            <b>Clients</b> {report ? 26 - (report.counts["locked-out"] ?? 0) : 26} of 26 connect
          </li>
          <li data-ok={!blocked}>
            <b>Curvefew</b> {blocked ? report?.headline : "Nobody is locked out, and nobody loses protection."}
          </li>
        </ul>
        <div className="merge">
          <button type="button" className="button" disabled={blocked}>
            {blocked ? "Merge blocked" : "Merge pull request"}
          </button>
          {gone && (
            <button type="button" className="plain" onClick={() => setGone(false)}>
              Put the word back
            </button>
          )}
        </div>
      </div>
      {gone && report && (
        <>
          <Street rows={report.rows} />
          <Key counts={report.counts} />
          <h2>The comment Curvefew leaves</h2>
          <Comment text={result?.comment ?? ""} />
        </>
      )}
    </>
  );
}

const LOOSE = TODAY.replace("TLSv1.2 TLSv1.3", "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3").replace(
  "    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;",
  "    ssl_ciphers    ALL:!aNULL:!eNULL:@SECLEVEL=0;\n    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;",
);

function Strictest({ call }: { call: Call }) {
  const [allowed, setAllowed] = useState(0);
  const [got, setGot] = useState<Awaited<ReturnType<typeof run>> | null>(null);
  const run = (n: number) => call("strictest", { before: LOOSE, allowed: n });
  // biome-ignore lint/correctness/useExhaustiveDependencies: run only depends on call
  useEffect(() => {
    let live = true;
    run(allowed).then(
      (r) => live && setGot(r),
      () => {},
    );
    return () => {
      live = false;
    };
  }, [allowed, call]);
  const id = useId();
  return (
    <>
      <h1 aria-live="polite">
        {allowed === 0
          ? "This is as strict as you can go for free"
          : got?.lost
            ? `Stricter still, if you can lose ${got.lost}`
            : "Losing that few doesn’t buy anything stricter"}
      </h1>
      <p className="sub">
        The shop starts with loose settings: TLS 1.0 and up, and {got?.ciphersBefore ?? "many"} ciphers. Curvefew
        searches for the tightest ones that lock nobody out, weaken nobody and slow nobody down.
      </p>
      <div className="slide">
        <label htmlFor={id}>
          Programs you could live without: <b>{allowed}</b>
        </label>
        <input
          id={id}
          type="range"
          min={0}
          max={16}
          value={allowed}
          onChange={(e) => setAllowed(Number(e.target.value))}
        />
      </div>
      {got && (
        <>
          <Street rows={got.report.rows} />
          <Key counts={got.report.counts} />
          <dl className="kept">
            <div>
              <dt>TLS versions</dt>
              <dd>{got.versions.join(", ")}</dd>
            </div>
            <div>
              <dt>Key exchange</dt>
              <dd>{got.groups.join(", ")}</dd>
            </div>
            <div>
              <dt>Older ciphers kept</dt>
              <dd>
                {got.versions.includes("TLS 1.2")
                  ? `${got.ciphers?.length ?? 0} of ${got.ciphersBefore}`
                  : "None needed. TLS 1.3 has its own three"}
              </dd>
            </div>
          </dl>
          <p className="fine-print">
            Tried {got.tried.toLocaleString("en-IN")} combinations on 26 programs in {Math.max(1, got.ms)} ms, in this
            tab.
          </p>
        </>
      )}
    </>
  );
}

type Point = [string, number, number]; // month-day, formula's guess, what really happened
type Year = { services: Record<string, Record<string, Point[]>> };
const NAMES: Record<string, string> = {
  outlook: "Outlook",
  teams: "Teams",
  youtube: "YouTube",
  "microsoft-update": "Microsoft Update",
  spotify: "Spotify",
  github: "GitHub",
};
const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];
const pct = (n: number) => `${n >= 10 ? n.toFixed(0) : n >= 1 ? n.toFixed(1) : n.toFixed(2)}%`;

function Missing() {
  const [year, setYear] = useState<Year | null>(null);
  const [service, setService] = useState("github");
  const [watch, setWatch] = useState("28");
  const [day, setDay] = useState(140);
  const [failed, setFailed] = useState(false);
  const load = useCallback(() => {
    setFailed(false);
    fetch("/unknowns.json")
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setYear, () => setFailed(true));
  }, []);
  useEffect(load, [load]);
  const pts = year?.services[service]?.[watch] ?? [];
  const at = Math.min(day, Math.max(0, pts.length - 1));
  const p = pts[at];
  const low = pts.filter((x) => x[2] > x[1]).length;
  const W = 900;
  const H = 260;
  const y = (v: number) => H - 24 - ((Math.log10(Math.max(v, 0.01)) + 2) / 4) * (H - 40);
  const x = (i: number) => 44 + (i / Math.max(1, pts.length - 1)) * (W - 54);
  const line = (k: 1 | 2) => pts.map((q, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(q[k]).toFixed(1)}`).join("");
  const when = p ? `${Number(p[0].slice(3))} ${MONTHS[Number(p[0].slice(0, 2)) - 1]}` : "";
  const id = useId();
  return (
    <>
      <h1>Pick a day to switch. Who would have surprised you?</h1>
      <p className="sub">
        This is a real year of traffic from a national network. You watch for a while, then switch. After that, some
        traffic comes from programs you had never seen.
      </p>
      <div className="choose">
        <label>
          Service
          <select value={service} onChange={(e) => setService(e.target.value)}>
            {Object.keys(NAMES).map((k) => (
              <option key={k} value={k}>
                {NAMES[k]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Watch first for
          <select value={watch} onChange={(e) => setWatch(e.target.value)}>
            <option value="7">1 week</option>
            <option value="28">4 weeks</option>
            <option value="56">8 weeks</option>
          </select>
        </label>
      </div>
      {failed && (
        <p className="problem" role="alert">
          The traffic data didn’t load.{" "}
          <button type="button" className="plain" onClick={load}>
            Try again
          </button>
        </p>
      )}
      {p && (
        <>
          <p className="verdict" aria-live="polite">
            Switch on {when} 2022, and <strong>{pct(p[2])}</strong> of the next month’s traffic comes from programs you
            never saw. The textbook formula told you <strong>{pct(p[1])}</strong>.
          </p>
          <Scroll label="Unseen traffic by switch day">
            <svg
              className="chart"
              viewBox={`0 0 ${W} ${H}`}
              role="img"
              aria-label={`Unseen traffic by switch day for ${NAMES[service]}`}
            >
              {[0.01, 0.1, 1, 10, 100].map((v) => (
                <g key={v}>
                  <path d={`M44 ${y(v)}H${W - 10}`} className="grid" />
                  <text x="38" y={y(v) + 4} textAnchor="end">
                    {v}%
                  </text>
                </g>
              ))}
              <path d={line(1)} className="guess" />
              <path d={line(2)} className="truth" />
              <path d={`M${x(at)} 12V${H - 24}`} className="now" />
              <circle cx={x(at)} cy={y(p[2])} r="5" className="dot" />
              <circle cx={x(at)} cy={y(p[1])} r="5" className="dot guess-dot" />
              {pts.map((q, i) =>
                q[0].endsWith("-01") ? (
                  <text key={q[0]} x={x(i)} y={H - 6} textAnchor="middle">
                    {MONTHS[Number(q[0].slice(0, 2)) - 1]?.slice(0, 3)}
                  </text>
                ) : null,
              )}
            </svg>
          </Scroll>
          <div className="slide">
            <label htmlFor={id}>Switch day</label>
            <input
              id={id}
              type="range"
              min={0}
              max={pts.length - 1}
              value={at}
              onChange={(e) => setDay(Number(e.target.value))}
            />
          </div>
          <ul className="key">
            <li>
              <i className="swatch truth-s" /> What really happened
            </li>
            <li>
              <i className="swatch guess-s" /> What the formula promised
            </li>
          </ul>
          <p>
            <strong>
              The formula was too low on {Math.round((low / pts.length) * 100)}% of days for {NAMES[service]}.
            </strong>{" "}
            So Curvefew never shows you one comforting number. It shows how your own past days turned out, and lets a
            live test catch the rest.
          </p>
          <p className="fine-print">
            Good–Turing estimate on a sample of <a href="https://zenodo.org/records/10608607">CESNET-TLS-Year22</a> (CC
            BY 4.0). Programs are told apart by JA3 fingerprint. The scale is logarithmic.
          </p>
        </>
      )}
    </>
  );
}

const decode = (b64: string) => new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
const encode = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

function Prove({ call, after }: { call: Call; after: string }) {
  const { result, error } = useRehearsal(call, TODAY, after);
  const [signed, setSigned] = useState<{ envelope: Envelope; public: PublicKey; keyId: string } | null>(null);
  const [text, setText] = useState("");
  const [verdict, setVerdict] = useState<{ ok: boolean; text: string } | null>(null);
  const report = result?.report;
  const summary = useMemo(
    () =>
      report && {
        headline: report.headline,
        counts: report.counts,
        programs: Object.fromEntries(report.rows.map((r) => [r.name, r.kind])),
      },
    [report],
  );
  const sign = () => {
    if (!summary) return;
    call("sign", { settings: after, results: summary }).then(
      (s) => {
        setSigned(s);
        setText(JSON.stringify(JSON.parse(decode(s.envelope.payload)), null, 1));
      },
      () => {},
    );
  };
  const original = signed ? JSON.stringify(JSON.parse(decode(signed.envelope.payload)), null, 1) : "";
  const check = useCallback(
    (now: string) => {
      if (!signed) return;
      const payload = now === original ? signed.envelope.payload : encode(now);
      call("check", { envelope: { ...signed.envelope, payload }, public: signed.public }).then(
        () => setVerdict({ ok: true, text: "Both signatures hold. Nobody has changed this record." }),
        (e: Error) => setVerdict({ ok: false, text: `${e.message[0]?.toUpperCase()}${e.message.slice(1)}.` }),
      );
    },
    [call, signed, original],
  );
  useEffect(() => {
    if (signed) check(text);
  }, [signed, text, check]);
  const id = useId();
  return (
    <>
      <h1>
        {!signed
          ? "Turn the rehearsal into proof"
          : verdict?.ok === false
            ? "Someone changed the record"
            : "Signed. Now try to cheat"}
      </h1>
      <p className="sub">
        An auditor asks what you tested before you changed your encryption. This signs your last rehearsal: “
        {report?.headline ?? "…"}”
      </p>
      {error && <p className="problem">{error}</p>}
      {!signed && (
        <button type="button" className="button" onClick={sign} disabled={!summary}>
          Sign it
        </button>
      )}
      {signed && (
        <>
          <p className="seal" data-ok={verdict?.ok ?? true} aria-live="polite">
            {verdict?.text}
          </p>
          <div className="editor">
            <label htmlFor={id}>The record. Change any letter</label>
            <div>
              <textarea
                id={id}
                value={text}
                rows={16}
                spellCheck={false}
                wrap="off"
                onChange={(e) => setText(e.target.value)}
              />
            </div>
          </div>
          <div className="merge">
            <button type="button" className="plain" onClick={() => setText(original)} disabled={text === original}>
              Undo my changes
            </button>
          </div>
          <dl className="kept">
            <div>
              <dt>Key</dt>
              <dd>{signed.keyId}</dd>
            </div>
            <div>
              <dt>Signature 1</dt>
              <dd>Ed25519, 64 bytes</dd>
            </div>
            <div>
              <dt>Signature 2</dt>
              <dd>ML-DSA-65, 3,309 bytes, post-quantum</dd>
            </div>
          </dl>
          <p className="fine-print">
            Both signatures must hold, so the record survives if one method is ever broken. The key was made in this tab
            and disappears when you close it. The format is an in-toto statement in a DSSE envelope.
          </p>
        </>
      )}
    </>
  );
}
