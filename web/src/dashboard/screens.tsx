import { Pane, Street } from "@/demo/Street";
import { say, sayChange } from "@/demo/words";
import {
  deleteEverything,
  invite,
  newProject,
  pairWatcher,
  plan,
  revokeWatcher,
  saveProject,
  stopCurfew,
  unplan,
} from "@/server/actions";
import type {
  Curfew,
  OneClient,
  Planned,
  Proof,
  Rehearsal,
  RehearsalRow,
  Settings,
  Surprise,
  Town,
} from "@/server/types";
import { Scroll } from "@/ui/Scroll";
import { Act, AddPasskey, Live } from "./Act";

const n = (v: number) => v.toLocaleString("en-IN");
const many = (v: number, one: string, more: string) => `${n(v)} ${v === 1 ? one : more}`;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const date = (iso: string) => `${Number(iso.slice(8, 10))} ${MONTHS[Number(iso.slice(5, 7)) - 1]}`;
const when = (iso: string) => `${date(iso)}, ${iso.slice(11, 16)} UTC`;
const plain = (name: string) => name.replace("Looks like ", "");
const pct = (v: number) => `${v === 0 ? 0 : v >= 10 ? v.toFixed(0) : v >= 1 ? v.toFixed(1) : v.toFixed(2)}%`;

function Chart({
  points,
  label,
  unit = n,
  mark,
}: {
  points: { day: string; v: number }[];
  label: string;
  unit?: (v: number) => string;
  mark?: string[];
}) {
  const W = 900;
  const H = 210;
  const top = Math.max(...points.map((p) => p.v), 1e-9);
  const x = (i: number) => 70 + (i / Math.max(1, points.length - 1)) * (W - 84);
  const y = (v: number) => H - 26 - (v / top) * (H - 44);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.v).toFixed(1)}`).join("");
  const ticks = [...new Set([0, 0.25, 0.5, 0.75, 1].map((k) => Math.round(k * (points.length - 1))))];
  return (
    <Scroll label={label}>
      <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label}>
        {[0, 0.5, 1].map((k) => (
          <g key={k}>
            <path d={`M70 ${y(top * k)}H${W - 14}`} className="grid" />
            <text x="62" y={y(top * k) + 4} textAnchor="end">
              {unit(k === 1 || unit !== n ? top * k : Math.round(top * k))}
            </text>
          </g>
        ))}
        <path d={line} className="flow" />
        {points.map((p, i) =>
          mark?.includes(p.day) ? <circle key={p.day} cx={x(i)} cy={y(p.v)} r="5" className="dot" /> : null,
        )}
        {ticks.map((i) => (
          <text key={i} x={x(i)} y={H - 5} textAnchor={i === 0 ? "start" : i === points.length - 1 ? "end" : "middle"}>
            {date(points[i]?.day ?? "")}
          </text>
        ))}
      </svg>
    </Scroll>
  );
}

function Start({ project, sample }: { project: string; sample: boolean }) {
  return (
    <>
      <p>Nothing has arrived yet. Connect a machine, then send it your first clients.</p>
      {!sample && <Act action={pairWatcher} project={project} button="Get a connection code" />}
      <pre>
        {"curvefew record --send /var/log/nginx/curvefew.log\ncurvefew rehearse --send nginx.conf nginx.new.conf"}
      </pre>
    </>
  );
}

export function TownScreen({
  town,
  last,
  base,
  project,
  sample,
}: {
  town: Town;
  last: Rehearsal | null;
  base: string;
  project: string;
  sample: boolean;
}) {
  const { clients, days } = town;
  if (clients.length === 0)
    return (
      <>
        <h1>Your town is empty</h1>
        <Start project={project} sample={sample} />
      </>
    );
  const end = days.at(-1)?.day ?? "";
  const fresh = clients.filter(
    (c) => end && (Date.parse(end) - Date.parse(c.first)) / 864e5 < 14 && c.first !== days[0]?.day,
  );
  return (
    <>
      <h1>
        {many(clients.length, "kind of client", "kinds of client")}
        {fresh.length > 0 ? `, ${fresh.length} new in two weeks` : " and nobody new in two weeks"}
      </h1>
      {last ? (
        <>
          <p className="sub">
            Lit by your last rehearsal, on {when(last.at)}:{" "}
            <a href={`${base}/rehearsals/${last.id}`}>{last.headline}</a>
          </p>
          <Street rows={last.rows.slice(0, 26)} />
        </>
      ) : (
        <p className="sub">Rehearse a change with --send to see who would go dark.</p>
      )}
      {days.length > 1 && (
        <>
          <h2>Connections a day</h2>
          <Chart
            points={days.map((d) => ({ day: d.day, v: d.seen }))}
            label="Connections a day"
            mark={days.filter((d) => d.fresh > 0 && d.day !== days[0]?.day).map((d) => d.day)}
          />
          <p className="fine-print">A dot marks a day when a kind of client appeared for the first time.</p>
        </>
      )}
      <h2>Everyone who connects</h2>
      <Scroll label="Everyone who connects">
        <table>
          <thead>
            <tr>
              <th scope="col">Client</th>
              <th scope="col">Connections</th>
              <th scope="col">Finished</th>
              <th scope="col">First seen</th>
              <th scope="col">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {clients.slice(0, 300).map((c) => (
              <tr key={c.hash}>
                <th scope="row">
                  <a href={`${base}/clients/${c.hash}`}>{plain(c.name)}</a>
                </th>
                <td>{n(c.seen)}</td>
                <td>{pct((100 * c.finished) / Math.max(1, c.seen))}</td>
                <td>{date(c.first)}</td>
                <td>{date(c.last)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Scroll>
      {clients.length > 300 && <p className="fine-print">Showing the 300 busiest.</p>}
    </>
  );
}

export function ClientScreen({ c }: { c: OneClient }) {
  return (
    <>
      <h1>{plain(c.name)}</h1>
      <p className="sub">
        {many(c.seen, "connection", "connections")} between {date(c.first)} and {date(c.last)}.
        {c.partial && " Rebuilt from a server log, so a few details are assumed."}
      </p>
      {c.days.length > 1 && (
        <Chart points={c.days.map((d) => ({ day: d.day, v: d.seen }))} label="Connections a day from this client" />
      )}
      {c.who.length > 0 && (
        <>
          <h2>Which partners use it</h2>
          <p>
            These are scrambled codes. Only someone with the key on your own machine can match them to names. Add them
            to curvefew.yml to see names there.
          </p>
          <ul>
            {c.who.map((w) => (
              <li key={w.who}>
                <code>{w.who}</code> {many(w.seen, "connection", "connections")}
              </li>
            ))}
          </ul>
        </>
      )}
      <h2>What it offers</h2>
      <details>
        <summary>Show the stored details</summary>
        <pre>{JSON.stringify(c.shape, null, 1)}</pre>
      </details>
    </>
  );
}

export function RehearsalsScreen({ list, base }: { list: RehearsalRow[]; base: string }) {
  const last = list[0];
  return (
    <>
      <h1>
        {last
          ? last.blocked
            ? "The last change would hurt someone"
            : "The last change was safe"
          : "No rehearsals yet"}
      </h1>
      {!last && <pre>{"curvefew rehearse --send nginx.conf nginx.new.conf"}</pre>}
      <ul className="lines">
        {list.map((r) => (
          <li key={r.id}>
            <Pane kind={r.blocked ? (r.counts["locked-out"] ? "locked-out" : "weaker") : "fine"} />
            <div>
              <a href={`${base}/rehearsals/${r.id}`}>{r.headline}</a>
              <span>
                {r.site} on {r.server}, {when(r.at)}, from {r.source}
              </span>
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}

export function RehearsalScreen({ r, base }: { r: Rehearsal; base: string }) {
  const hit = r.rows.filter((x) => x.kind === "locked-out" || x.kind === "weaker" || x.kind === "extra-trip");
  return (
    <>
      <h1>{r.headline}</h1>
      <p className="sub">
        {r.site} on {r.server}, {when(r.at)}, from {r.source}.
        {r.proof && (
          <>
            {" "}
            This result is <a href={`${base}/proof`}>signed</a>.
          </>
        )}
      </p>
      <Street rows={r.rows.slice(0, 52)} />
      {hit.length > 0 && (
        <Scroll label="Clients that change">
          <table>
            <thead>
              <tr>
                <th scope="col">Client</th>
                <th scope="col">Today</th>
                <th scope="col">After</th>
                <th scope="col">Why</th>
                <th scope="col">Smallest fix</th>
              </tr>
            </thead>
            <tbody>
              {hit.slice(0, 300).map((x) => (
                <tr key={x.id + x.name}>
                  <th scope="row">{plain(x.name)}</th>
                  <td>{say(x.before)}</td>
                  <td>
                    <Pane kind={x.kind} /> {say(x.after)}
                  </td>
                  <td>{x.reason}</td>
                  <td>{x.fix?.length ? x.fix.map(sayChange).join(", and ") : "undo the change"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Scroll>
      )}
    </>
  );
}

function Plans({ plans, project, sample }: { plans: Planned[]; project: string; sample: boolean }) {
  const last = (iso: string) => new Date(Date.parse(iso) - 864e5).toISOString(); // a freeze ends at midnight after its last day
  return (
    <>
      <h2>Calendar</h2>
      <p>
        No window opens on a freeze day when the gate runs with <code>--send</code>. A planned window is a note for your
        team. Someone still has to start it.
      </p>
      <ul className="lines">
        {plans.map((p) => (
          <li key={p.id}>
            <Pane kind={p.kind === "freeze" ? "still-out" : "fine"} />
            <div>
              <b>{p.note}</b>
              <span>
                {p.kind === "window"
                  ? `Window: ${when(p.starts)}, for ${many(Math.round((Date.parse(p.ends) - Date.parse(p.starts)) / 60_000), "minute", "minutes")}`
                  : `Freeze: ${date(p.starts)}${date(p.starts) === date(last(p.ends)) ? "" : ` to ${date(last(p.ends))}`}`}
              </span>
            </div>
            {!sample && <Act action={unplan} project={project} button="Remove" hidden={{ entry: p.id }} />}
          </li>
        ))}
      </ul>
      {!sample && (
        <div className="plans">
          <Act action={plan} project={project} button="Plan a window" hidden={{ kind: "window" }}>
            <label>
              Day
              <input type="date" name="from" required />
            </label>
            <label>
              Start time, in UTC
              <input type="time" name="at" required />
            </label>
            <label>
              Minutes
              <input type="number" name="minutes" min={1} max={1440} defaultValue={10} required />
            </label>
            <label>
              What it tests
              <input name="note" required maxLength={120} placeholder="TLS 1.3 only" />
            </label>
          </Act>
          <Act action={plan} project={project} button="Add a freeze" hidden={{ kind: "freeze" }}>
            <label>
              First day
              <input type="date" name="from" required />
            </label>
            <label>
              Last day
              <input type="date" name="to" />
            </label>
            <label>
              Why
              <input name="note" required maxLength={120} placeholder="Month end" />
            </label>
          </Act>
        </div>
      )}
    </>
  );
}

export function CurfewsScreen({
  list,
  plans,
  project,
  sample,
}: {
  list: Curfew[];
  plans: Planned[];
  project: string;
  sample: boolean;
}) {
  const open = list.find((c) => !c.closed);
  return (
    <>
      <h1>{open ? (open.silent ? "The gate has gone quiet" : "A window is open right now") : "No window is open"}</h1>
      <p className="sub">
        In a curfew window each client gets one live try on the new settings. Windows are started from your own machine,
        never from here.
      </p>
      {open && (
        <div className="open">
          {!sample && <Live every={3000} />}
          {open.silent && (
            <p className="problem">
              {open.watcher} hasn’t reported for over 30 seconds. HAProxy closes the window by itself 12 seconds after
              it loses contact with Curvefew.
            </p>
          )}
          <dl className="tally">
            <div>
              <dt>Clients tried</dt>
              <dd>{n(open.tried)}</dd>
            </div>
            <div>
              <dt>Passed</dt>
              <dd>{n(open.passed)}</dd>
            </div>
            <div>
              <dt>Failed once</dt>
              <dd>{n(open.failed)}</dd>
            </div>
            <div>
              <dt>Odds against “all is well”</dt>
              <dd>{open.bet >= 1 ? `${n(Math.round(Math.min(open.bet, 9999)))} to 1` : "below 1 to 1"}</dd>
            </div>
          </dl>
          {open.stopAsked ? (
            <p>Stopping. It takes up to four seconds.</p>
          ) : (
            <Act action={stopCurfew} project={project} button="Stop now" danger hidden={{ curfew: open.id }} />
          )}
        </div>
      )}
      {list.length === 0 && <pre>{"curvefew ring start --send --for 10m"}</pre>}
      <ul className="lines">
        {list
          .filter((c) => c.closed)
          .map((c) => (
            <li key={c.id}>
              <Pane kind={c.failed > 0 ? "locked-out" : "fine"} />
              <div>
                <b>
                  {many(c.tried, "client", "clients")} tried, {n(c.failed)} failed once
                </b>
                <span>
                  {when(c.opened)}, from {c.watcher}. Closed because {c.why || "it ended"}.
                </span>
              </div>
            </li>
          ))}
      </ul>
      <Plans plans={plans} project={project} sample={sample} />
    </>
  );
}

/** Some programs only run at certain times. Which of those times has this project seen? */
function Calendar({ days }: { days: Town["days"] }) {
  const seen = days.filter((d) => d.seen > 0).map((d) => new Date(`${d.day}T00:00:00Z`));
  const lastOfMonth = seen.filter((d) => new Date(d.getTime() + 864e5).getUTCDate() === 1);
  const times = [
    { one: "month end", more: "month ends", n: lastOfMonth.length },
    { one: "quarter end", more: "quarter ends", n: lastOfMonth.filter((d) => d.getUTCMonth() % 3 === 2).length },
    { one: "weekend", more: "weekends", n: seen.filter((d) => d.getUTCDay() === 6).length },
    { one: "year end", more: "year ends", n: lastOfMonth.filter((d) => d.getUTCMonth() === 11).length },
  ];
  const [met, missed] = [times.filter((t) => t.n > 0), times.filter((t) => t.n === 0)];
  if (seen.length === 0) return null;
  return (
    <>
      <h2>{missed.length ? "Gaps in what you’ve watched" : "What you’ve watched"}</h2>
      <p>
        In the last three months you watched {many(seen.length, "day", "days")}
        {met.length > 0 && `, with ${met.map((t) => many(t.n, t.one, t.more)).join(", ")}`}.
        {missed.length > 0 && ` You haven’t watched a ${missed.map((t) => t.one).join(", or a ")} yet.`} Only you know
        the rest, such as a payday or a big sale.
      </p>
    </>
  );
}

export function UnknownsScreen({ list, days }: { list: Surprise[]; days: Town["days"] }) {
  if (list.length < 7)
    return (
      <>
        <h1>Who haven’t you met yet?</h1>
        <p className="sub">
          Once you have watched for about six weeks, this page looks back at each day and shows how much of the next
          four weeks’ traffic came from clients you hadn’t seen by then.
        </p>
        <Calendar days={days} />
      </>
    );
  const sorted = list.map((p) => p.share).sort((a, b) => a - b);
  const at = (q: number) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] ?? 0;
  const worst = list.reduce((a, b) => (b.share > a.share ? b : a));
  return (
    <>
      <h1>On a typical day, {pct(at(0.5))} of what came next was new to you</h1>
      <p className="sub">
        Each point is a day in your past. If you had switched that day, this is the share of the next four weeks’
        traffic from clients you hadn’t met.
      </p>
      <Chart
        points={list.map((p) => ({ day: p.day, v: p.share }))}
        label="Share of later traffic that was new, by day"
        unit={pct}
      />
      <p>
        The worst day was {date(worst.day)}, at {pct(worst.share)}. This is your own track record, not a promise. New
        clients can still turn up, and jobs that run once a month or once a year are the ones most often missed. Use a
        live window for the rest.
      </p>
      <Calendar days={days} />
    </>
  );
}

export function ProofScreen({ list, project, sample }: { list: Proof[]; project: string; sample: boolean }) {
  return (
    <>
      <h1>{list.length ? "Signed records you can hand to an auditor" : "No signed records yet"}</h1>
      <p className="sub">
        Each one names the exact settings by fingerprint and carries two signatures, one of them post-quantum. Anyone
        can check it with <code>curvefew verify</code>, without this site.
      </p>
      {list.length > 0 && (
        <p>
          For a yearly review such as PCI DSS 12.3.3, download them into a folder and run{" "}
          <code>curvefew audit nginx.conf --records folder</code>. It adds an inventory of what is in use and marks what
          only a person can answer.
        </p>
      )}
      <ul className="lines">
        {list.map((p) => (
          <li key={p.id}>
            <Pane kind="fine" />
            <div>
              {sample ? (
                <b>{p.name}</b>
              ) : (
                <a href={`/dashboard/${project}/proof/${p.id}/file`}>Download the record for {p.name}</a>
              )}
              <span>
                {when(p.at)}, signed with key {p.key}, settings {p.digest.slice(0, 16)}…
              </span>
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}

export function SettingsScreen({
  s,
  name,
  project,
  owner,
  sample,
}: {
  s: Settings;
  name: string;
  project: string;
  owner: boolean;
  sample: boolean;
}) {
  return (
    <>
      <h1>Settings</h1>
      <h2>Connected machines</h2>
      <ul className="lines">
        {s.watchers.map((w) => (
          <li key={w.id}>
            <Pane kind={w.revoked ? "locked-out" : "fine"} />
            <div>
              <b>{w.name}</b>
              <span>
                key {w.key},{" "}
                {w.revoked ? "disconnected" : w.lastSeen ? `last heard ${when(w.lastSeen)}` : "not heard from yet"}
              </span>
            </div>
            {!sample && !w.revoked && (
              <Act action={revokeWatcher} project={project} button="Disconnect" hidden={{ watcher: w.id }} />
            )}
          </li>
        ))}
      </ul>
      {!sample && <Act action={pairWatcher} project={project} button="Get a connection code" />}
      {!sample && owner && (
        <>
          <h2>Project</h2>
          <Act action={saveProject} project={project} button="Save">
            <label>
              Name
              <input name="name" defaultValue={name} required maxLength={60} />
            </label>
            <label>
              GitHub repository that may send results
              <input
                name="repository"
                defaultValue={s.repository ?? ""}
                placeholder="owner/name"
                maxLength={201}
                spellCheck={false}
              />
            </label>
          </Act>
          <p className="fine-print">
            The check proves which repository it runs in with GitHub’s own identity token, so there is no secret to
            store. Your project number is <code>{project}</code>.
          </p>
          <Act action={newProject} project={project} button="Add another project" />
        </>
      )}
      <h2>People</h2>
      <ul>
        {s.members.map((m) => (
          <li key={m.name + m.role}>
            {m.name}, {m.role}
          </li>
        ))}
      </ul>
      {!sample && owner && <Act action={invite} project={project} button="Make an invitation link" />}
      {!sample && <AddPasskey />}
      <h2>What happened here</h2>
      <p className="seal" data-ok={s.auditOk}>
        {s.auditOk
          ? "Each line is locked to the one before it, and the chain is whole."
          : "A line in this list was changed or removed."}
      </p>
      <ol className="audit">
        {s.audit.map((a) => (
          <li key={a.n}>
            <time dateTime={a.at}>{when(a.at)}</time> {a.who} {a.what}
          </li>
        ))}
      </ol>
      {!sample && owner && (
        <>
          <h2>Leave</h2>
          <p>This deletes your team, its projects and everything in them, right away. It can’t be undone.</p>
          <Act action={deleteEverything} project={project} button="Delete everything" danger />
        </>
      )}
    </>
  );
}
