import type { DB, Person } from "./db";
import type {
  Curfew,
  OneClient,
  Planned,
  Proof,
  Rehearsal,
  RehearsalRow,
  Settings,
  Source,
  Surprise,
  Town,
} from "./types";

const day = (c: string) => `to_char(${c}, 'YYYY-MM-DD')`;
const time = (c: string) => `to_char(${c} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`;
/** Days watched before the "who would have surprised you" question can be asked, and how far it looks ahead. */
const AHEAD = 28;

const TOTALS = `select c.hash, c.name, ${day("c.first")} first, ${day("c.last")} last, coalesce(s.seen, 0)::float8 seen,
  coalesce(s.finished, 0)::float8 finished, coalesce(s.partners, 0)::int partners, c.partial, c.shape from client c
  left join (select hash, sum(seen) seen, sum(finished) finished, count(distinct nullif(who, '')) partners from sighting where project = $1 group by hash) s
  using (hash) where c.project = $1`;
const REHEARSAL = `id, site, server, headline, blocked, source, counts, ${time("at")} at`;

export async function fromDatabase(db: DB, me: Person): Promise<Source> {
  const p = me.project;
  const all = async <T extends object>(sql: string, args: unknown[] = [p]) => (await db.query<T>(sql, args)).rows;
  const projects = await all<{ id: string; name: string; org: string }>(
    "select j.id, j.name, o.name org from project j join org o on o.id = j.org order by j.created",
    [],
  );
  const current = projects.find((j) => j.id === p) ?? { id: p, name: "", org: "" };
  return {
    head: { me: me.name, role: me.role, org: current.org, projects, current },
    async town(): Promise<Town> {
      return {
        clients: await all(
          `select hash, name, first, last, seen, finished, partners from (${TOTALS}) t order by finished desc, seen desc, hash limit 2000`,
        ),
        days: await all(`select ${day("s.day")} "day", sum(s.seen)::float8 seen, coalesce(sum(s.seen) filter (where c.first = s.day), 0)::float8 fresh
          from sighting s join client c using (project, hash) where s.project = $1 and s.day > now() - interval '92 days' group by s.day order by s.day`),
      };
    },
    async client(hash) {
      const [c] = await all<OneClient>(`${TOTALS} and c.hash = $2`, [p, hash]);
      if (!c) return null;
      return {
        ...c,
        days: await all(
          `select ${day("day")} "day", sum(seen)::float8 seen from sighting where project = $1 and hash = $2 group by day order by day`,
          [p, hash],
        ),
        who: await all(
          `select who, sum(seen)::float8 seen from sighting where project = $1 and hash = $2 and who <> '' group by who order by 2 desc limit 50`,
          [p, hash],
        ),
      };
    },
    surprises: () =>
      all<Surprise>(
        `with d as (select distinct day from sighting where project = $1), ends as (select max(day) last, min(day) start from d)
         select ${day("d.day")} "day", coalesce(100 * sum(s.finished) filter (where c.first > d.day) / nullif(sum(s.finished), 0), 0)::float8 share
         from d cross join ends join sighting s on s.project = $1 and s.day > d.day and s.day <= d.day + ${AHEAD}
         join client c on c.project = $1 and c.hash = s.hash
         where d.day <= ends.last - ${AHEAD} and d.day >= ends.start + 6 group by d.day order by d.day`,
      ),
    rehearsals: () =>
      all<RehearsalRow>(`select ${REHEARSAL} from rehearsal where project = $1 order by rehearsal.at desc limit 100`),
    async rehearsal(id) {
      if (!/^[0-9a-f-]{36}$/.test(id)) return null;
      return (
        (
          await all<Rehearsal>(`select ${REHEARSAL}, rows, proof from rehearsal where project = $1 and id = $2`, [
            p,
            id,
          ])
        )[0] ?? null
      );
    },
    curfews: () =>
      all<Curfew>(`select f.id, w.name watcher, ${time("opened")} opened, ${time("ends")} ends, ${time("closed")} closed, coalesce(why, '') why,
        known, tried, passed, failed, bet, stop_asked is not null "stopAsked", closed is null and heard < now() - interval '30 seconds' silent
        from curfew f join watcher w on w.id = f.watcher where f.project = $1 order by f.opened desc limit 50`),
    calendar: () =>
      all<Planned>(
        `select id, kind, ${time("starts")} starts, ${time("ends")} ends, note from calendar where project = $1 and calendar.ends > now() order by calendar.starts limit 100`,
      ),
    proofs: () =>
      all<Proof>(
        `select id, name, digest, key, ${time("at")} at from proof where project = $1 order by proof.at desc limit 100`,
      ),
    async settings(): Promise<Settings> {
      const [j] = await all<{ repository: string | null }>("select repository from project where id = $1");
      const [ok] = await all<{ ok: boolean }>("select audit_ok() ok", []);
      return {
        repository: j?.repository ?? null,
        watchers: await all(
          `select id, name, key, ${time("last_seen")} "lastSeen", revoked is not null revoked from watcher where project = $1 order by created`,
        ),
        members: await all("select name, role from team()", []),
        audit: await all(`select n::int, ${time("at")} at, who, what from audit order by audit.n desc limit 30`, []),
        auditOk: ok?.ok ?? false,
      };
    },
  };
}
