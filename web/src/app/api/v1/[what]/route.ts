import { address, allowed, type DB, sha, tx } from "@/server/db";
import { repositoryOf } from "@/server/github";
import * as inputs from "@/server/inputs";
import { readRecord } from "@/server/record";
import { asWatcher, checkSigned, isRefusal, keyId, type Refusal, readBody } from "@/server/signed";

export const dynamic = "force-dynamic";
const MAX_CLIENTS = 20_000;

const reply = (x: unknown) =>
  isRefusal(x) ? Response.json({ error: x.error }, { status: x.status }) : Response.json(x);
/** Notes are typed by teammates and end up in a terminal. */
const plain = (s: string) => s.replace(/[^\p{L}\p{N} .,'’()_-]/gu, "?").slice(0, 80);
const bad = (error: string, status = 400): Refusal => ({ status, error });

async function store(db: DB, project: string, org: string, input: unknown, source: string) {
  const p = inputs.rehearsals.safeParse(input);
  if (!p.success) return bad("this result is not in a form the site understands");
  let proof: string | null = null;
  if (p.data.record) {
    const about = readRecord(p.data.record);
    if (!about) return bad("the signed record does not hold");
    const { rows } = await db.query<{ id: string }>(
      "insert into proof (org, project, name, digest, key, record) values ($1,$2,$3,$4,$5,$6) returning id",
      [org, project, about.name, about.digest, about.key, p.data.record],
    );
    proof = rows[0]?.id ?? null;
  }
  for (const r of p.data.reports)
    await db.query(
      "insert into rehearsal (org, project, site, server, headline, counts, rows, blocked, source, proof) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
      [org, project, r.site, r.server, r.headline, r.counts, JSON.stringify(r.rows), r.blocked, source, proof],
    );
  // Keep the newest 500 for each server.
  await db.query(
    "delete from rehearsal where project = $1 and id in (select id from rehearsal where project = $1 order by at desc offset 500)",
    [project],
  );
  return { stored: p.data.reports.length, proof };
}

const routes: Record<string, (request: Request) => Promise<unknown>> = {
  /** A new watcher trades its one-time code for a connection. It signs, so it must hold the keys it sends. */
  async pair(request) {
    if (!(await allowed(`pair ${address(request.headers)}`, 30))) return bad("too many tries. Wait a few minutes", 429);
    const s = await checkSigned(request, async (id, body) => {
      const p = inputs.pair.safeParse(body);
      return p.success && keyId(p.data) === id ? p.data : null;
    });
    if (isRefusal(s)) return s;
    const p = inputs.pair.parse(s.body);
    const id = await tx(async (db) => {
      const { rows } = await db.query<{ id: string | null }>("select pair_watcher($1,$2,$3,$4,$5) id", [
        sha(p.code),
        p.name,
        s.key,
        p.ed25519,
        p.mldsa65,
      ]);
      return rows[0]?.id;
    });
    return id ? { watcher: id } : bad("that code is wrong, used or older than 15 minutes", 403);
  },

  sightings: (request) =>
    asWatcher(request, async (db, w, body) => {
      const p = inputs.sightings.safeParse(body);
      if (!p.success) return bad("these counts are not in a form the site understands");
      // Numbered batches make a repeat harmless. The row lock makes two at once take turns.
      const next = await db.query("update watcher set batch = $2 where id = $1 and batch < $2", [
        w.watcher,
        p.data.batch,
      ]);
      if (next.rowCount === 0) return { stored: 0, repeat: true };
      const today = Date.now();
      const rows = p.data.rows.filter((r) => Math.abs(today - Date.parse(r.day)) < 400 * 864e5);
      const have = await db.query<{ n: string }>("select count(*) n from client where project = $1", [w.project]);
      const room = MAX_CLIENTS - Number(have.rows[0]?.n ?? 0);
      let made = 0;
      let left = 0;
      for (const r of rows) {
        const known = await db.query(
          "update client set first = least(first, $3), last = greatest(last, $3) where project = $1 and hash = $2",
          [w.project, r.hash, r.day],
        );
        if (known.rowCount === 0) {
          if (made >= room) {
            left++;
            continue;
          }
          made++;
          await db.query("insert into client values ($1,$2,$3,$4,$5,$6,$7,$7) on conflict do nothing", [
            w.org,
            w.project,
            r.hash,
            r.name,
            r.shape,
            r.partial,
            r.day,
          ]);
        }
        await db.query(
          "insert into sighting values ($1,$2,$3,$4,$5,$6,$7) on conflict (project, day, hash, who) do update set seen = sighting.seen + excluded.seen, finished = sighting.finished + excluded.finished",
          [w.org, w.project, r.day, r.hash, r.who, r.seen, r.finished],
        );
      }
      return { stored: rows.length - left, left };
    }),

  async rehearsals(request) {
    const auth = request.headers.get("authorization");
    if (!auth?.startsWith("Bearer "))
      return asWatcher(request, (db, w, body) => store(db, w.project, w.org, body, "a watcher"));
    if (!(await allowed(`check ${address(request.headers)}`, 60))) return bad("too many requests", 429);
    const repo = await repositoryOf(auth.slice(7));
    if (!repo) return bad("GitHub’s identity token does not hold", 401);
    const body = await readBody(request);
    if (isRefusal(body)) return body;
    let input: { project?: unknown };
    try {
      input = JSON.parse(body.toString("utf8"));
    } catch {
      return bad("the request is not JSON");
    }
    const project = String(input?.project ?? "");
    if (!/^[0-9a-f-]{36}$/.test(project)) return bad("say which project this is for");
    return tx(async (db) => {
      const { rows } = await db.query<{ org: string | null }>("select enter_repository($1,$2) org", [project, repo]);
      const org = rows[0]?.org;
      return org ? store(db, project, org, input, repo) : bad(`${repo} is not linked to that project`, 403);
    });
  },

  /** The gate reports in every few seconds. The answer says whether someone pressed stop. */
  curfews: (request) =>
    asWatcher(request, async (db, w, body) => {
      const p = inputs.curfew.safeParse(body);
      if (!p.success) return bad("this window is not in a form the site understands");
      const c = p.data;
      const { rows } = await db.query<{ stop_asked: Date | null; fresh: boolean }>(
        `insert into curfew (id, org, project, watcher, ends, known, tried, passed, failed, bet, closed, why)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, case when $11 then now() end, $12)
         on conflict (id) do update set heard = now(), known = $6, tried = $7, passed = $8, failed = $9, bet = $10,
           closed = coalesce(curfew.closed, excluded.closed), why = coalesce(nullif($12, ''), curfew.why)
         where curfew.watcher = $4
         returning stop_asked, (xmax = 0) fresh`,
        [c.id, w.org, w.project, w.watcher, c.ends, c.known, c.tried, c.passed, c.failed, c.bet, c.closed, c.why],
      );
      if (!rows[0]) return bad("that window belongs to another watcher", 403);
      if (rows[0].fresh) await db.query("select note('opened a curfew window')");
      if (c.closed) await db.query("select note($1)", [`closed a curfew window: ${c.why}`]);
      if (rows[0].stop_asked) return { stop: true, why: "someone pressed stop on the dashboard" };
      const freeze = c.anyway
        ? undefined
        : (
            await db.query<{ note: string }>(
              "select note from calendar where project = $1 and kind = 'freeze' and starts <= now() and ends > now() limit 1",
              [w.project],
            )
          ).rows[0];
      return freeze ? { stop: true, why: `the dashboard has a freeze: ${plain(freeze.note)}` } : { stop: false };
    }),
};

export async function POST(request: Request, { params }: { params: Promise<{ what: string }> }) {
  const { what } = await params;
  const route = Object.hasOwn(routes, what) ? routes[what] : undefined;
  if (!route) return reply(bad("there is nothing here", 404));
  try {
    return reply(await route(request));
  } catch (e) {
    console.error("api", what, e instanceof Error ? e.message : e);
    return reply(bad("something went wrong on our side", 500));
  }
}
