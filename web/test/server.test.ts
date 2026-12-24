// Runs against a real Postgres and a running site. See the "test:server" script.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject, randomBytes, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import pg from "pg";

const SITE = process.env.SITE_URL ?? "http://localhost:4310";
const owner = new pg.Pool({ connectionString: process.env.DATABASE_OWNER_URL });
const app = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const sha = (v: string | Buffer) => createHash("sha256").update(v).digest();
const TABLES = [
  "org",
  "member",
  "invite",
  "project",
  "pairing",
  "watcher",
  "client",
  "sighting",
  "rehearsal",
  "proof",
  "curfew",
  "calendar",
  "audit",
];

type Keys = { ed: KeyObject; pq: KeyObject; ed25519: string; mldsa65: string; id: string };
function makeKeys(): Keys {
  const ed = generateKeyPairSync("ed25519");
  const pq = generateKeyPairSync("ml-dsa-65" as "ed25519");
  const tail = (k: KeyObject, n: number) => k.export({ type: "spki", format: "der" }).subarray(-n).toString("base64");
  const ed25519 = tail(ed.publicKey, 32);
  const mldsa65 = tail(pq.publicKey, 1952);
  return {
    ed: ed.privateKey,
    pq: pq.privateKey,
    ed25519,
    mldsa65,
    id: sha(`${ed25519}|${mldsa65}`).toString("hex").slice(0, 16),
  };
}
type Change = {
  created?: number;
  nonce?: string;
  body?: string;
  path?: string;
  dropPQ?: boolean;
  badPQ?: boolean;
  badEd?: boolean;
  keyid?: string;
  swap?: boolean;
};
function signed(k: Keys, what: string, data: unknown, c: Change = {}) {
  const body = JSON.stringify(data);
  const digest = `sha-256=:${sha(body).toString("base64")}:`;
  const nonce = c.nonce ?? randomBytes(18).toString("base64url");
  const params = (alg: string) =>
    `("@method" "@target-uri" "content-digest");created=${c.created ?? Math.floor(Date.now() / 1000)};nonce="${nonce}";keyid="${c.keyid ?? k.id}";alg="${alg}"`;
  const base = (p: string) =>
    Buffer.from(
      `"@method": POST\n"@target-uri": ${SITE}/api/v1/${what}\n"content-digest": ${digest}\n"@signature-params": ${p}`,
    );
  const [e, q] = [params("ed25519"), params("ml-dsa-65")];
  const s1 = sign(null, base(e), k.ed);
  const s2 = sign(null, base(q), k.pq);
  if (c.badEd) s1[5] = (s1[5] ?? 0) ^ 1;
  if (c.badPQ) s2[900] = (s2[900] ?? 0) ^ 1;
  const headers = {
    "content-type": "application/json",
    "content-digest": digest,
    "signature-input": c.dropPQ ? `ed=${e}` : `ed=${e}, pq=${q}`,
    signature: c.dropPQ
      ? `ed=:${s1.toString("base64")}:`
      : `ed=:${s1.toString("base64")}:, pq=:${s2.toString("base64")}:`,
  };
  return fetch(`${SITE}/api/v1/${c.path ?? what}`, { method: "POST", headers, body: c.body ?? body });
}

type Team = { token: string; person: string; org: string; project: string; keys: Keys; watcher: string };
async function team(name: string): Promise<Team> {
  const person = (await owner.query("select new_person($1, $2) id", [name, randomBytes(32)])).rows[0].id;
  const token = randomBytes(24).toString("base64url");
  await owner.query("insert into auth.session values ($1, $2, now() + interval '1 hour')", [sha(token), person]);
  const { org, project } = (
    await owner.query("select m.org, p.id project from member m join project p on p.org = m.org where m.person = $1", [
      person,
    ])
  ).rows[0];
  const code = randomBytes(18).toString("base64url");
  await owner.query("insert into pairing values ($1,$2,$3, now() + interval '15 minutes')", [sha(code), org, project]);
  const keys = makeKeys();
  const r = await signed(keys, "pair", { code, name, ed25519: keys.ed25519, mldsa65: keys.mldsa65 });
  assert.equal(r.status, 200, await r.clone().text());
  return { token, person, org, project, keys, watcher: (await r.json()).watcher };
}
const shape = { rec: 769, ver: 771, sid: 32, ciphers: [4865], comp: "AA==", hasExt: true, exts: [{ t: 10, l: [29] }] };
const row = (hash: string, seen = 5) => ({
  day: new Date().toISOString().slice(0, 10),
  hash,
  name: "Looks like Java 8",
  shape,
  partial: false,
  who: "",
  seen,
  finished: seen,
});
const report = {
  site: "a.test",
  server: "nginx",
  headline: "Nobody",
  counts: { fine: 1 },
  blocked: false,
  rows: [{ id: "x", name: "Java 8", kind: "fine", before: { ok: true }, after: { ok: true } }],
};
const page = (t: Team | null, path: string) =>
  fetch(`${SITE}${path}`, { redirect: "manual", headers: t ? { cookie: `__Host-curvefew=${t.token}` } : {} });

let a: Team;
let b: Team;
before(async () => {
  await owner.query("delete from auth.hit");
  [a, b] = [await team("Asha"), await team("Bela")];
  for (const t of [a, b]) {
    assert.equal((await signed(t.keys, "sightings", { batch: 1, rows: [row("00112233445566aa")] })).status, 200);
    assert.equal((await signed(t.keys, "rehearsals", { reports: [report] })).status, 200);
    assert.equal((await signed(t.keys, "curfews", curfew(randomUUID()))).status, 200);
    await owner.query("insert into proof (org, project, name, digest, key, record) values ($1,$2,'x',$3,'k','{}')", [
      t.org,
      t.project,
      "0".repeat(64),
    ]);
    await owner.query(
      "insert into calendar (org, project, kind, starts, ends, note) values ($1,$2,'window', now() + interval '1 day', now() + interval '2 days', 'x')",
      [t.org, t.project],
    );
    await owner.query("insert into invite values ($1,$2,$3, now() + interval '1 day')", [
      randomBytes(32),
      t.org,
      t.person,
    ]);
    await owner.query("insert into pairing values ($1,$2,$3, now() + interval '1 day')", [
      randomBytes(32),
      t.org,
      t.project,
    ]);
  }
});
const curfew = (id: string) => ({
  id,
  ends: "2030-01-01T00:00:00Z",
  closed: false,
  why: "",
  known: 1,
  tried: 1,
  passed: 1,
  failed: 0,
  bet: 1,
});
/** Stands in for GitHub. The site is started with GITHUB_URL and GITHUB_API pointing here. */
const hub = { user: { id: 0, login: "x", name: "" } as Record<string, unknown>, challenge: "", asked: [] as string[] };
const github = createServer(async (q, r) => {
  let body = "";
  for await (const c of q) body += c;
  hub.asked.push(`${q.method} ${q.url}`);
  r.setHeader("content-type", "application/json");
  if (q.url === "/login/oauth/access_token") {
    const b = JSON.parse(body);
    const good = b.code === "good" && b.client_secret && sha(b.code_verifier).toString("base64url") === hub.challenge;
    r.end(JSON.stringify(good ? { access_token: "gho_test" } : { error: "bad_verification_code" }));
  } else r.end(JSON.stringify(q.headers.authorization === "Bearer gho_test" ? hub.user : {}));
});
before(() => new Promise<void>((done) => github.listen(Number(process.env.GITHUB_PORT ?? 4399), "127.0.0.1", done)));
after(() => github.close());
const cookies = (r: Response) =>
  r.headers
    .getSetCookie()
    .map((c) => c.split(";")[0] ?? "")
    .filter((c) => !c.endsWith("="))
    .join("; ");
const say = (step: string, body: object, cookie = "") =>
  fetch(`${SITE}/api/auth/${step}`, { method: "POST", headers: { origin: SITE, cookie }, body: JSON.stringify(body) });
async function throughGithub(
  user: Record<string, unknown>,
  c: { code?: string; state?: string; cookie?: string; invite?: string } = {},
) {
  hub.user = user;
  const start = await say("github", c.invite ? { invite: c.invite } : {});
  const to = new URL((await start.json()).url);
  hub.challenge = to.searchParams.get("code_challenge") ?? "";
  const q = new URLSearchParams({ code: c.code ?? "good", state: c.state ?? to.searchParams.get("state") ?? "" });
  const cookie = c.cookie ?? cookies(start);
  const url = `${SITE}/api/github/back?${q}`;
  const back = await fetch(url, { redirect: "manual", headers: { cookie } });
  return { to, back, cookie: cookies(back), again: () => fetch(url, { redirect: "manual", headers: { cookie } }) };
}

after(async () => {
  await owner.query("delete from org where id = any($1)", [[a.org, b.org]]);
  await owner.query("delete from auth.person where id = any($1)", [[a.person, b.person]]);
  await Promise.all([owner.end(), app.end()]);
});

test("the website's database account has no special powers", async () => {
  const { rows } = await app.query(
    "select rolsuper, rolbypassrls, rolcreaterole, rolcreatedb from pg_roles where rolname = current_user",
  );
  assert.deepEqual(rows[0], { rolsuper: false, rolbypassrls: false, rolcreaterole: false, rolcreatedb: false });
  const off = await owner.query(
    "select relname from pg_class where relnamespace = 'public'::regnamespace and relkind = 'r' and not relrowsecurity",
  );
  assert.deepEqual(off.rows, [], "every company table has row security");
  const covered = await owner.query(
    "select relname from pg_class where relnamespace = 'public'::regnamespace and relkind = 'r' order by 1",
  );
  assert.deepEqual(
    covered.rows.map((r) => r.relname),
    [...TABLES].sort(),
    "this test knows every table",
  );
});

test("without a door, every company table looks empty", async () => {
  for (const t of TABLES) assert.equal((await app.query(`select count(*)::int n from ${t}`)).rows[0].n, 0, t);
});

test("one company sees its own rows and none of another's", async () => {
  const db = await app.connect();
  try {
    await db.query("begin");
    await db.query("select * from enter_person($1)", [sha(a.token)]);
    for (const t of TABLES) {
      const col = t === "org" ? "id" : "org";
      const { rows } = await db.query(
        `select count(*) filter (where ${col} = $1)::int mine, count(*) filter (where ${col} <> $1)::int theirs from ${t}`,
        [a.org],
      );
      assert.ok(rows[0].mine > 0, `${t} has a row of our own, so this test means something`);
      assert.equal(rows[0].theirs, 0, t);
    }
    for (const sql of [
      `update rehearsal set headline = 'x' where project = '${b.project}'`,
      `delete from client where project = '${b.project}'`,
      `update curfew set stop_asked = now() where project = '${b.project}'`,
    ])
      assert.equal((await db.query(sql)).rowCount, 0, sql);
    await db.query("savepoint s");
    await assert.rejects(
      db.query("insert into client values ($1,$2,'00112233445566bb','x','{}',false,now(),now())", [b.org, b.project]),
      /row-level security/,
    );
    await db.query("rollback to s");
    await assert.rejects(db.query("update audit set what = 'x'"), /permission denied/);
    await db.query("rollback to s");
    await assert.rejects(
      db.query("insert into audit values ($1, 99, now(), 'x', 'x', '', '')", [a.org]),
      /permission denied/,
    );
    await db.query("rollback");
    assert.equal(
      (await db.query("select count(*)::int n from client")).rows[0].n,
      0,
      "the door closes with the transaction",
    );
  } finally {
    db.release();
  }
});

test("a signed-in person cannot open another company's pages", async () => {
  assert.equal((await page(a, `/dashboard/${a.project}`)).status, 200);
  for (const path of ["", "/clients/00112233445566aa", "/rehearsals", "/curfews", "/proof", "/settings"]) {
    const r = await page(a, `/dashboard/${b.project}${path}`);
    assert.equal(r.status, 307, path);
    assert.equal((await page(null, `/dashboard/${a.project}${path}`)).status, 307, path);
  }
  const { id } = (await owner.query("select id from proof where project = $1", [b.project])).rows[0];
  assert.equal((await page(a, `/dashboard/${b.project}/proof/${id}/file`)).status, 404);
  assert.equal((await page(a, `/dashboard/${a.project}/proof/${id}/file`)).status, 404);
  assert.equal((await page(b, `/dashboard/${b.project}/proof/${id}/file`)).status, 200);
});

test("only a request with two good signatures gets in", async () => {
  const ok = { batch: 2, rows: [] };
  const other = makeKeys();
  const cases: [string, Change, Keys][] = [
    ["only the old signature", { dropPQ: true }, a.keys],
    ["a broken post-quantum signature", { badPQ: true }, a.keys],
    ["a broken Ed25519 signature", { badEd: true }, a.keys],
    ["a changed body", { body: '{"batch":3,"rows":[]}' }, a.keys],
    ["sent to another address", { path: "rehearsals" }, a.keys],
    ["six minutes old", { created: Math.floor(Date.now() / 1000) - 360 }, a.keys],
    ["six minutes ahead", { created: Math.floor(Date.now() / 1000) + 360 }, a.keys],
    ["an unknown key", {}, other],
    ["someone else's key name", { keyid: a.keys.id }, other],
  ];
  for (const [name, change, keys] of cases)
    assert.equal((await signed(keys, "sightings", ok, change)).status, 401, name);
  assert.equal((await signed(a.keys, "sightings", ok)).status, 200);
});

test("a captured request cannot be sent again", async () => {
  const nonce = randomBytes(18).toString("base64url");
  const body = curfew(randomUUID());
  assert.equal((await signed(a.keys, "curfews", body, { nonce })).status, 200);
  assert.equal((await signed(a.keys, "curfews", body, { nonce })).status, 401);
  const burst = randomBytes(18).toString("base64url");
  const all = await Promise.all(Array.from({ length: 12 }, () => signed(a.keys, "curfews", body, { nonce: burst })));
  assert.equal(all.filter((r) => r.status === 200).length, 1, "twelve copies at once");
});

test("sending the same batch twice counts once", async () => {
  const hash = "00112233445566cc";
  const batch = { batch: 50, rows: [row(hash, 7)] };
  const all = await Promise.all(Array.from({ length: 6 }, () => signed(a.keys, "sightings", batch)));
  assert.ok(all.every((r) => r.status === 200));
  const { rows } = await owner.query("select sum(seen)::int n from sighting where project = $1 and hash = $2", [
    a.project,
    hash,
  ]);
  assert.equal(rows[0].n, 7);
});

test("a watcher cannot touch another company's window", async () => {
  const id = randomUUID();
  assert.equal((await signed(b.keys, "curfews", curfew(id))).status, 200);
  const r = await signed(a.keys, "curfews", { ...curfew(id), closed: true, why: "mine now" });
  assert.notEqual(r.status, 200);
  assert.equal((await owner.query("select closed from curfew where id = $1", [id])).rows[0].closed, null);
});

test("a disconnected watcher is shut out", async () => {
  const c = await team("Chitra");
  assert.equal((await signed(c.keys, "sightings", { batch: 1, rows: [] })).status, 200);
  await owner.query("update watcher set revoked = now() where id = $1", [c.watcher]);
  assert.equal((await signed(c.keys, "sightings", { batch: 2, rows: [] })).status, 401);
  await owner.query("delete from org where id = $1", [c.org]);
  await owner.query("delete from auth.person where id = $1", [c.person]);
});

test("a machine can move to another project, and the old connection ends", async () => {
  const c = await team("Divya");
  const d = await team("Esha");
  const code = randomBytes(18).toString("base64url");
  await owner.query("insert into pairing values ($1,$2,$3, now() + interval '15 minutes')", [
    sha(code),
    d.org,
    d.project,
  ]);
  assert.equal(
    (await signed(c.keys, "pair", { code, name: "moved", ed25519: c.keys.ed25519, mldsa65: c.keys.mldsa65 })).status,
    200,
  );
  assert.equal((await signed(c.keys, "sightings", { batch: 1, rows: [row("00112233445566ff")] })).status, 200);
  const { rows } = await owner.query("select project from client where hash = '00112233445566ff'");
  assert.deepEqual(rows, [{ project: d.project }], "its counts go only to the new project");
  await owner.query("delete from org where id = any($1)", [[c.org, d.org]]);
  await owner.query("delete from auth.person where id = any($1)", [[c.person, d.person]]);
});

test("a connection code works once and runs out", async () => {
  const code = randomBytes(18).toString("base64url");
  await owner.query("insert into pairing values ($1,$2,$3, now() + interval '15 minutes')", [
    sha(code),
    a.org,
    a.project,
  ]);
  const tries = await Promise.all(
    [makeKeys(), makeKeys(), makeKeys()].map((k) =>
      signed(k, "pair", { code, name: "x", ed25519: k.ed25519, mldsa65: k.mldsa65 }),
    ),
  );
  assert.equal(tries.filter((r) => r.status === 200).length, 1);
  const old = randomBytes(18).toString("base64url");
  await owner.query("insert into pairing values ($1,$2,$3, now() - interval '1 second')", [sha(old), a.org, a.project]);
  const k = makeKeys();
  assert.equal((await signed(k, "pair", { code: old, name: "x", ed25519: k.ed25519, mldsa65: k.mldsa65 })).status, 403);
  // Someone who sees the code cannot connect a key they do not hold.
  const thief = makeKeys();
  assert.equal(
    (await signed(thief, "pair", { code, name: "x", ed25519: a.keys.ed25519, mldsa65: a.keys.mldsa65 })).status,
    401,
  );
});

test("hostile input is refused or made harmless", async () => {
  const bad = [
    { batch: 60, rows: [{ ...row("x") }] },
    { batch: 60, rows: [{ ...row("00112233445566dd"), seen: -1 }] },
    { batch: 60, rows: [{ ...row("00112233445566dd"), extra: 1 }] },
    { batch: "60", rows: [] },
    { batch: 60, rows: Array.from({ length: 1001 }, () => row("00112233445566dd")) },
    [],
    null,
  ];
  for (const x of bad)
    assert.equal((await signed(a.keys, "sightings", x)).status, 400, JSON.stringify(x)?.slice(0, 60));
  // The site may hang up before a huge upload has finished, which counts as refused.
  const huge = await signed(a.keys, "sightings", { batch: 61, rows: [], pad: "x".repeat(3 << 20) }).then(
    (r) => r.status,
    () => 413,
  );
  assert.equal(huge, 413);
  const nasty = "<img src=x onerror=alert(1)> [x](https://evil.example) @everyone";
  assert.equal(
    (await signed(a.keys, "sightings", { batch: 62, rows: [{ ...row("00112233445566ee"), name: nasty }] })).status,
    200,
  );
  const { rows } = await owner.query("select name from client where project = $1 and hash = '00112233445566ee'", [
    a.project,
  ]);
  assert.doesNotMatch(rows[0].name, /[<>[\]@]|:\/\//);
  for (const what of ["__proto__", "constructor", "toString", "nothing"])
    assert.equal((await fetch(`${SITE}/api/v1/${what}`, { method: "POST", body: "{}" })).status, 404, what);
});

test("a signed record that was changed is refused", async () => {
  const text = (n: number) =>
    Buffer.from(JSON.stringify({ subject: [{ name: "nginx.conf", digest: { sha256: String(n).repeat(64) } }] }));
  const kind = "application/vnd.in-toto+json";
  const pae = (p: Buffer) => Buffer.concat([Buffer.from(`DSSEv1 ${kind.length} ${kind} ${p.length} `), p]);
  const k = a.keys;
  const record = (p: Buffer, from = p) => ({
    payloadType: kind,
    payload: p.toString("base64"),
    signatures: [
      { keyid: `ed25519:${k.id}`, sig: sign(null, pae(from), k.ed).toString("base64") },
      { keyid: `mldsa65:${k.id}`, sig: sign(null, pae(from), k.pq).toString("base64") },
    ],
    publicKey: { ed25519: k.ed25519, mldsa65: k.mldsa65 },
  });
  assert.equal((await signed(k, "rehearsals", { reports: [report], record: record(text(1)) })).status, 200);
  assert.equal((await signed(k, "rehearsals", { reports: [report], record: record(text(2), text(1)) })).status, 400);
});

test("a made-up GitHub token is refused", async () => {
  const claims = Buffer.from(
    JSON.stringify({
      iss: "https://token.actions.githubusercontent.com",
      aud: SITE,
      repository: "a/b",
      iat: Math.floor(Date.now() / 1000),
    }),
  ).toString("base64url");
  for (const alg of ["none", "HS256", "RS256"]) {
    const token = `${Buffer.from(JSON.stringify({ alg, kid: "x" })).toString("base64url")}.${claims}.${alg === "none" ? "" : "AAAA"}`;
    const r = await fetch(`${SITE}/api/v1/rehearsals`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: JSON.stringify({ project: a.project, reports: [report] }),
    });
    assert.equal(r.status, 401, alg);
  }
});

test("a repository can only write to the project that names it", async () => {
  await owner.query("update project set repository = 'asha/shop' where id = $1", [a.project]);
  const enter = async (project: string, repo: string) =>
    (await app.query("select enter_repository($1,$2) org", [project, repo])).rows[0].org;
  assert.equal(await enter(a.project, "asha/shop"), a.org);
  assert.equal(await enter(a.project, "mallory/shop"), null);
  assert.equal(await enter(b.project, "asha/shop"), null);
});

test("changing the history shows", async () => {
  const ok = async () => {
    const db = await app.connect();
    try {
      await db.query("begin");
      await db.query("select * from enter_person($1)", [sha(a.token)]);
      return (await db.query("select audit_ok() ok")).rows[0].ok;
    } finally {
      await db.query("rollback");
      db.release();
    }
  };
  assert.equal(await ok(), true);
  const { rows } = await owner.query("select n, what from audit where org = $1 order by n limit 1", [a.org]);
  await owner.query("update audit set what = 'nothing happened' where org = $1 and n = $2", [a.org, rows[0].n]);
  assert.equal(await ok(), false);
  await owner.query("update audit set what = $3 where org = $1 and n = $2", [a.org, rows[0].n, rows[0].what]);
  assert.equal(await ok(), true);
  await owner.query("delete from audit where org = $1 and n = $2", [a.org, rows[0].n]);
  assert.equal(await ok(), false);
});

test("GitHub sign-in makes one person, and a second visit finds them again", async () => {
  const user = { id: 990001, login: "octo", name: "Octo <b>Cat</b> 🐙" };
  const one = await throughGithub(user);
  assert.equal(one.to.searchParams.get("scope"), null, "no permissions are asked for");
  assert.equal(one.back.headers.get("location"), `${SITE}/dashboard`);
  assert.match(one.cookie, /__Host-curvefew=/);
  assert.ok(
    hub.asked.some((x) => x.startsWith("DELETE /applications/")),
    "the token is given back",
  );
  const made = await owner.query(
    "select p.id, p.name from auth.github g join auth.person p on p.id = g.person where g.id = 990001",
  );
  assert.equal(made.rows[0].name, "Octo bCatb");
  await throughGithub(user);
  assert.equal((await owner.query("select count(*)::int n from auth.github where id = 990001")).rows[0].n, 1);
  assert.match((await one.again()).headers.get("location") ?? "", /problem=late/, "the same answer works once");

  // Signing in with GitHub alone never unlocks a risky change or a new passkey later on.
  const id = made.rows[0].id;
  const s = await owner.query("select confirmed < now() - interval '1 year' old from auth.session where person = $1", [
    id,
  ]);
  assert.ok(s.rows.length === 2 && s.rows.every((r) => r.old));
  assert.equal((await say("add", {}, one.cookie)).status, 200, "right after signing in, a first passkey can be added");
  await owner.query("update auth.session set expires = expires - interval '10 minutes' where person = $1", [id]);
  assert.equal((await say("add", {}, one.cookie)).status, 400);
  await owner.query("insert into auth.passkey values ('p-990001', $1, 'x')", [id]);
  assert.deepEqual(await (await say("add", {}, one.cookie)).json(), { confirm: true }, "the old passkey is asked for");
  await owner.query("delete from org where id in (select org from member where person = $1)", [id]);
  await owner.query("delete from auth.person where id = $1", [id]);
  assert.equal((await owner.query("select count(*)::int n from auth.github where id = 990001")).rows[0].n, 0);
});

test("GitHub sign-in refuses forged, foreign and broken answers", async () => {
  const user = { id: 990002, login: "mallory" };
  const other = await say("github", {}); // a sign-in started in another browser
  for (const [c, problem] of [
    [{ state: "made-up" }, "late"],
    [{ cookie: "" }, "late"],
    [{ cookie: cookies(other) }, "late"],
    [{ code: "bad" }, "github"],
    [{ invite: "not-an-invitation" }, "invite"],
  ] as const) {
    const r = await throughGithub(user, c);
    assert.equal(r.back.headers.get("location"), `${SITE}/dashboard?problem=${problem}`);
    assert.doesNotMatch(r.cookie, /__Host-curvefew=/);
  }
  for (const id of ["990002", null, 1.5, {}]) {
    const r = await throughGithub({ id, login: "x" });
    assert.match(r.back.headers.get("location") ?? "", /problem=github/);
  }
  assert.equal((await owner.query("select count(*)::int n from auth.github")).rows[0].n, 0);
  assert.equal((await fetch(`${SITE}/dashboard?problem=<script>`)).status, 200);
});

test("a freeze in the calendar closes a window, unless the person at the gate insists", async () => {
  const now = curfew(randomUUID());
  const ask = async (more = {}) => (await signed(a.keys, "curfews", { ...now, ...more })).json();
  assert.deepEqual(await ask(), { stop: false });
  const freeze = (t: Team, note: string) =>
    owner.query(
      "insert into calendar (org, project, kind, starts, ends, note) values ($1,$2,'freeze', now() - interval '1 hour', now() + interval '1 hour', $3)",
      [t.org, t.project, note],
    );
  await freeze(b, "not mine");
  assert.deepEqual(await ask(), { stop: false }, "another company's freeze means nothing");
  await freeze(a, "Sale\u001b[31m day");
  assert.deepEqual(await ask(), { stop: true, why: "the dashboard has a freeze: Sale??31m day" });
  assert.deepEqual(await ask({ anyway: true }), { stop: false });
});

test("SSH clients are stored, and only with plain algorithm names", async () => {
  const ssh = {
    software: "OpenSSH_9.6p1",
    kex: ["curve25519-sha256"],
    hostKeys: ["ssh-ed25519"],
    ciphers: ["aes256-ctr"],
    macs: ["hmac-sha1"],
  };
  const send = (batch: number, s: object) =>
    signed(a.keys, "sightings", {
      batch,
      rows: [{ ...row("99112233445566aa"), name: "OpenSSH 9.6p1", shape: { ssh: s } }],
    });
  const later = Date.now() * 2;
  assert.equal((await send(later, { ...ssh, kex: ["<script>"] })).status, 400);
  assert.equal((await send(later, { ...ssh, address: "10.0.0.1" })).status, 400);
  assert.equal((await send(later, ssh)).status, 200);
  assert.match(await (await page(a, `/dashboard/${a.project}/clients/99112233445566aa`)).text(), /curve25519-sha256/);
});

test("sign-in steps refuse other sites, old steps and too many tries", async () => {
  const post = (step: string, origin: string | null, body: object = {}) =>
    fetch(`${SITE}/api/auth/${step}`, {
      method: "POST",
      headers: origin ? { origin } : {},
      body: JSON.stringify(body),
    });
  assert.equal((await post("in", "https://evil.example")).status, 403);
  assert.equal((await post("in", null)).status, 403);
  assert.equal((await post("in", SITE)).status, 200);
  assert.equal((await post("signed-in", SITE, { response: { id: "x" } })).status, 400, "no challenge");
  let last = 0;
  for (let i = 0; i < 7; i++) last = (await post("recover", SITE, { code: `WRONG-${i}` })).status;
  assert.equal(last, 429, "recovery codes cannot be guessed at speed");
});

test("the clean-up address needs its secret", async () => {
  assert.equal((await fetch(`${SITE}/api/sweep`)).status, 404);
  assert.equal(
    (await fetch(`${SITE}/api/sweep`, { headers: { authorization: `Bearer ${process.env.CRON_SECRET}` } })).status,
    200,
  );
});
