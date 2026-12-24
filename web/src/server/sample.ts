import atlas from "@/data/atlas.json";
import { digestOf } from "./record";
import type { ClientRow, Curfew, Rehearsal, Source } from "./types";

/** A made-up shop that anyone can look around in. The programs and their results are real, the traffic is not. */
const DAYS = 90;
const share: Record<string, number> = {
  "Chrome 161": 5200,
  "Safari 27.2": 3900,
  "Firefox 162": 610,
  "Node 24": 2900,
  "Node 20": 1700,
  "Python 3.12": 1500,
  "Java 21": 1300,
  "Go 1.24": 980,
  "PHP 8.1": 720,
  "Java 8": 260,
  "curl 8.5.0": 190,
  "Ruby 2.7": 150,
  "PHP 7.2": 40,
  "OpenSSL 1.1.1o": 60,
  "Python 3.6": 12,
};
const LATE: Record<string, number> = {
  "Ruby 2.7": 21,
  "Python 3.6": 47,
  "PHP 7.2": 33,
  "OpenSSL 1.1.1o": 58,
  "Chrome 161": 9,
};
const PARTNERS: Record<string, number> = { "Java 8": 1, "Java 21": 3, "PHP 7.2": 1 };

const noise = (i: number) => {
  const x = Math.sin(i * 127.1 + 11.7) * 43758.5453;
  return x - Math.floor(x);
};

export function sample(now = new Date()): Source {
  const today = Math.floor(now.getTime() / 864e5) * 864e5;
  const date = (i: number) => new Date(today - (DAYS - 1 - i) * 864e5).toISOString().slice(0, 10);
  const ago = (days: number, hours = 0) =>
    `${new Date(today - days * 864e5 + hours * 36e5).toISOString().slice(0, 19)}Z`;
  const programs = Object.entries(share).filter(([n]) => atlas.some((a) => a.name === n));
  const table = programs.map(([name, base], k) => ({
    name,
    hash: digestOf(name).slice(0, 16),
    counts: Array.from({ length: DAYS }, (_, i) => {
      if (i < (LATE[name] ?? 0)) return 0;
      if (name === "Python 3.6" && i % 30 !== 17) return 0; // a job that runs once a month
      const weekend = [0, 6].includes(new Date(today - (DAYS - 1 - i) * 864e5).getUTCDay());
      return Math.round(base * (0.8 + 0.4 * noise(i * 31 + k)) * (weekend ? 0.55 : 1));
    }),
  }));
  const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);
  const first = (c: number[]) => c.findIndex((n) => n > 0);
  const clients: ClientRow[] = table
    .map((t) => ({
      hash: t.hash,
      name: `Looks like ${t.name}`,
      seen: Math.round(sum(t.counts) * 1.01),
      finished: sum(t.counts),
      first: date(first(t.counts)),
      last: date(t.counts.findLastIndex((n) => n > 0)),
      partners: PARTNERS[t.name] ?? 0,
    }))
    .sort((a, b) => b.finished - a.finished);

  const rehearse = (
    id: string,
    headline: string,
    rule: "post-quantum-only" | "tls13-only" | "legacy",
    days: number,
    source: string,
  ): Rehearsal => {
    const rows: Rehearsal["rows"] = clients.map((c) => {
      const a = atlas.find((x) => `Looks like ${x.name}` === c.name);
      const ok = !!a?.works[rule];
      const pq = !!a?.works["post-quantum-only"];
      const before = {
        ok: true,
        version: a?.works["tls13-only"] ? 772 : 771,
        group: pq ? 4588 : a?.works["tls13-only"] ? 29 : 24,
      };
      const quantum = rule === "post-quantum-only";
      return {
        id: c.hash,
        name: c.name,
        kind: ok ? "fine" : "locked-out",
        before,
        after: ok ? before : { ok: false },
        reason: ok ? undefined : quantum ? "It has no post-quantum key exchange." : "It cannot use TLS 1.3.",
        fix: ok ? undefined : [quantum ? { kind: "group", value: "X25519" } : { kind: "version", value: "TLS 1.2" }],
      };
    });
    const out = rows.filter((r) => r.kind === "locked-out").length;
    return {
      id,
      site: "api.example-shop.test",
      server: "nginx:1.31-alpine-slim",
      headline: headline.replace("#", String(out)).replace("programs", out === 1 ? "program" : "programs"),
      blocked: out > 0,
      source,
      at: ago(days, 10),
      counts: { fine: rows.length - out, "locked-out": out },
      rows,
      proof: id === "3" ? "1" : null,
    };
  };
  const rehearsals = [
    rehearse("1", "# programs would be locked out.", "post-quantum-only", 2, "example/shop"),
    rehearse("2", "# programs would be locked out.", "tls13-only", 9, "example/shop"),
    rehearse("3", "Nobody is locked out, and nobody loses protection.", "legacy", 16, "a watcher"),
  ];
  const curfews: Curfew[] = [
    {
      id: "1",
      watcher: "edge-1",
      opened: ago(5, 2),
      ends: ago(5, 2.2),
      closed: ago(5, 2.05),
      why: "more clients failed than is normal",
      known: 212,
      tried: 58,
      passed: 53,
      failed: 5,
      bet: 1840,
      stopAsked: false,
      silent: false,
    },
    {
      id: "2",
      watcher: "edge-1",
      opened: ago(14, 2),
      ends: ago(14, 2.2),
      closed: ago(14, 2.2),
      why: "the time was up",
      known: 405,
      tried: 402,
      passed: 401,
      failed: 1,
      bet: 0.4,
      stopAsked: false,
      silent: false,
    },
  ];
  const project = { id: "sample", name: "Example shop" };
  return {
    head: { me: "Visitor", role: "member", org: "Sample", projects: [project], current: project },
    town: async () => ({
      clients,
      days: Array.from({ length: DAYS }, (_, i) => ({
        day: date(i),
        seen: sum(table.map((t) => t.counts[i] ?? 0)),
        fresh: sum(table.map((t) => (i > 0 && first(t.counts) === i ? (t.counts[i] ?? 0) : 0))),
      })),
    }),
    client: async (hash) => {
      const c = clients.find((x) => x.hash === hash);
      const t = table.find((x) => x.hash === hash);
      const a = atlas.find((x) => x.name === t?.name);
      if (!c || !t || !a) return null;
      return {
        ...c,
        partial: false,
        shape: { versions: a.versions, groups: a.groups },
        days: t.counts.map((seen, i) => ({ day: date(i), seen })),
        who: Array.from({ length: c.partners }, (_, i) => ({
          who: digestOf(`${t.name}${i}`).slice(0, 18),
          seen: Math.round(c.seen / (c.partners + i)),
        })),
      };
    },
    surprises: async () =>
      Array.from({ length: DAYS - 28 - 6 }, (_, k) => {
        const i = k + 6;
        const ahead = (t: (typeof table)[number]) => sum(t.counts.slice(i + 1, i + 29));
        const total = sum(table.map(ahead));
        return { day: date(i), share: (100 * sum(table.filter((t) => first(t.counts) > i).map(ahead))) / total };
      }),
    rehearsals: async () => rehearsals,
    rehearsal: async (id) => rehearsals.find((r) => r.id === id) ?? null,
    curfews: async () => curfews,
    calendar: async () => [
      { id: "1", kind: "window", starts: ago(-3, 2), ends: ago(-3, 2.25), note: "TLS 1.3 only, partners told" },
      { id: "2", kind: "freeze", starts: ago(-6), ends: ago(-9), note: "Month end" },
    ],
    proofs: async () => [
      { id: "1", name: "nginx.conf", digest: digestOf("sample"), key: "1f0c9a63d2be7745", at: ago(16, 10) },
    ],
    settings: async () => ({
      repository: "example/shop",
      watchers: [{ id: "1", name: "edge-1", key: "1f0c9a63d2be7745", lastSeen: ago(0, 1), revoked: false }],
      members: [{ name: "Visitor", role: "member" }],
      audit: [
        {
          n: 3,
          at: ago(5, 2.05),
          who: "a watcher",
          what: "closed a curfew window: more clients failed than is normal",
        },
        { n: 2, at: ago(5, 2), who: "a watcher", what: "opened a curfew window" },
        { n: 1, at: ago(89, 9), who: "edge-1", what: "connected the watcher edge-1" },
      ],
      auditOk: true,
    }),
  };
}
