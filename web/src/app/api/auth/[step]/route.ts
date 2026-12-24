import {
  type AuthenticationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { z } from "zod";
import { address, allowed, type DB, secret, sha, tx } from "@/server/db";
import { askGithub, type Github, hasGithub } from "@/server/oauth";
import { endSession, passkeyRight, recall, remember, sameSite, site, startSession, token } from "@/server/session";

export const dynamic = "force-dynamic";
const rpID = () => new URL(site()).hostname;
const name = z
  .string()
  .trim()
  .min(1)
  .max(60)
  .regex(/^[\p{L}\p{N} .'’_-]+$/u, "Use letters, numbers and spaces in your name");
class Say extends Error {}

type Join = { step: "join"; name: string; invite: string | null };
type Add = { step: "add"; person: string };
type In = { step: "in" };

async function whoAmI(db: DB) {
  const t = await token();
  if (!t) return null;
  const { rows } = await db.query<{ person: string }>(
    "select person from auth.session where hash = $1 and expires > now()",
    [sha(t)],
  );
  return rows[0]?.person ?? null;
}
const newKey = (userName: string, exclude: { id: string }[] = []) =>
  generateRegistrationOptions({
    rpName: "Curvefew",
    rpID: rpID(),
    userName,
    attestationType: "none",
    excludeCredentials: exclude,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
async function checkNew(response: RegistrationResponseJSON, challenge: string) {
  const v = await verifyRegistrationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: site(),
    expectedRPID: rpID(),
    requireUserVerification: true,
  });
  if (!v.verified) throw new Say("That passkey could not be checked. Try again.");
  return v.registrationInfo.credential;
}
const save = (db: DB, person: string, c: Awaited<ReturnType<typeof checkNew>>) =>
  db.query("insert into auth.passkey values ($1,$2,$3,$4,$5)", [
    c.id,
    person,
    Buffer.from(c.publicKey),
    c.counter,
    c.transports ?? [],
  ]);
const code = () => secret(15).replace(/[-_]/g, "x").toUpperCase().match(/.{5}/g)?.join("-") ?? "";
const tidy = (s: string) => sha(s.trim().toUpperCase());

const steps: Record<string, (body: Record<string, unknown>) => Promise<unknown>> = {
  join: (b) =>
    tx(async (db) => {
      const n = name.safeParse(b.name);
      if (!n.success) throw new Say(n.error.issues[0]?.message ?? "Enter your name");
      const o = await newKey(n.data);
      const invite = typeof b.invite === "string" && b.invite ? b.invite.slice(0, 80) : null;
      await remember(db, o.challenge, { step: "join", name: n.data, invite } satisfies Join);
      return o;
    }),
  joined: (b) =>
    tx(async (db) => {
      const r = await recall<Join>(db, "join");
      if (!r) throw new Say("That took too long. Start again.");
      const c = await checkNew(b.response as RegistrationResponseJSON, r.challenge);
      const recovery = code();
      let person = "";
      try {
        const { rows } = await db.query<{ id: string }>("select new_person($1,$2,$3) id", [
          r.kind.name,
          tidy(recovery),
          r.kind.invite ? sha(r.kind.invite) : null,
        ]);
        person = rows[0]?.id ?? "";
      } catch (e) {
        if (e instanceof Error && e.message === "invite")
          throw new Say("That invitation was used already, or has run out. Ask for a new one.");
        throw e;
      }
      await save(db, person, c);
      await startSession(db, person);
      return { recovery };
    }),
  in: () =>
    tx(async (db) => {
      const o = await generateAuthenticationOptions({ rpID: rpID(), userVerification: "required" });
      await remember(db, o.challenge, { step: "in" } satisfies In);
      return o;
    }),
  "signed-in": (b) =>
    tx(async (db) => {
      const r = await recall<In>(db, "in");
      if (!r) throw new Say("That took too long. Try again.");
      const response = b.response as AuthenticationResponseJSON;
      const { rows } = await db.query<{ id: string; person: string; public_key: Buffer; counter: string }>(
        "select id, person, public_key, counter from auth.passkey where id = $1",
        [String(response?.id ?? "")],
      );
      const k = rows[0];
      if (!k) throw new Say("This site doesn’t know that passkey.");
      const v = await verifyAuthenticationResponse({
        response,
        expectedChallenge: r.challenge,
        expectedOrigin: site(),
        expectedRPID: rpID(),
        requireUserVerification: true,
        credential: { id: k.id, publicKey: new Uint8Array(k.public_key), counter: Number(k.counter) },
      });
      if (!v.verified) throw new Say("That passkey could not be checked. Try again.");
      await db.query("update auth.passkey set counter = $2 where id = $1", [k.id, v.authenticationInfo.newCounter]);
      const me = await whoAmI(db);
      if (me && me !== k.person) throw new Say("That passkey belongs to someone else. Sign out first.");
      await endSession(db); // a new token each time, so an old copy stops working
      await startSession(db, k.person);
      return { ok: true };
    }),
  recover: (b) =>
    tx(async (db) => {
      const recovery = code();
      const { rows } = await db.query<{ id: string }>(
        "update auth.person set recovery = $2 where recovery = $1 returning id",
        [tidy(String(b.code ?? "")), tidy(recovery)],
      );
      if (!rows[0]) throw new Say("That recovery code is wrong, or was used already.");
      // Whoever lost their device should not stay signed in on it.
      await db.query("delete from auth.session where person = $1", [rows[0].id]);
      await startSession(db, rows[0].id);
      return { recovery };
    }),
  /** Sends someone to GitHub. The state and the PKCE secret stay here, tied to this browser. */
  github: (b) =>
    tx(async (db) => {
      if (!hasGithub()) throw new Say("GitHub sign-in is not set up here.");
      const [state, verifier] = [secret(24), secret(48)];
      const invite = typeof b.invite === "string" && b.invite ? b.invite.slice(0, 80) : null;
      await remember(db, state, { step: "github", verifier, invite } satisfies Github, "lax");
      return { url: askGithub(state, verifier) };
    }),
  add: () =>
    tx(async (db) => {
      const right = await passkeyRight(db);
      if (!right) throw new Say("Sign in first.");
      // Otherwise a stolen session could add its own passkey and then confirm anything.
      if (!right.ok && right.has) return { confirm: true };
      if (!right.ok)
        throw new Say("Sign out, sign in with GitHub again, and add the passkey within five minutes of that.");
      const person = right.person;
      const { rows } = await db.query<{ id: string; name: string }>(
        "select k.id, p.name from auth.person p left join auth.passkey k on k.person = p.id where p.id = $1",
        [person],
      );
      const o = await newKey(
        rows[0]?.name ?? "me",
        rows.filter((x) => x.id),
      );
      await remember(db, o.challenge, { step: "add", person } satisfies Add);
      return o;
    }),
  added: (b) =>
    tx(async (db) => {
      const r = await recall<Add>(db, "add");
      if (!r || r.kind.person !== (await whoAmI(db))) throw new Say("That took too long. Start again.");
      await save(db, r.kind.person, await checkNew(b.response as RegistrationResponseJSON, r.challenge));
      await db.query("update auth.session set confirmed = now() where hash = $1", [sha((await token()) ?? "")]);
      return { ok: true };
    }),
  out: () =>
    tx(async (db) => {
      await endSession(db);
      return { ok: true };
    }),
};

export async function POST(request: Request, { params }: { params: Promise<{ step: string }> }) {
  const { step } = await params;
  const run = Object.hasOwn(steps, step) ? steps[step] : undefined;
  if (!run) return Response.json({ error: "There is nothing here." }, { status: 404 });
  if (!(await sameSite())) return Response.json({ error: "Open the site and try again." }, { status: 403 });
  try {
    const most = step === "recover" ? 5 : 30;
    if (!(await allowed(`${step} ${address(request.headers)}`, most)))
      return Response.json({ error: "Too many tries. Wait a few minutes." }, { status: 429 });
    const text = await request.text();
    if (text.length > 60_000) return Response.json({ error: "Too large." }, { status: 413 });
    return Response.json(await run(text ? JSON.parse(text) : {}), { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    if (e instanceof Say) return Response.json({ error: e.message }, { status: 400 });
    console.error("auth", step, e instanceof Error ? e.message : e);
    return Response.json({ error: "That didn’t work. Try again." }, { status: 400 });
  }
}
