import { cookies, headers } from "next/headers";
import { type DB, secret, sha } from "./db";

const HOURS = 12;
export const site = () => process.env.SITE_URL ?? "https://curvefew.vercel.app";
export const COOKIE = "__Host-curvefew";
const options = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const;

export const token = async () => (await cookies()).get(COOKIE)?.value;

/** confirmed says that the person has just used a passkey, which risky changes ask for. */
export async function startSession(db: DB, person: string, confirmed = true) {
  const t = secret();
  await db.query(
    "insert into auth.session values ($1, $2, now() + make_interval(hours => $3), case when $4 then now() else to_timestamp(0) end)",
    [sha(t), person, HOURS, confirmed],
  );
  (await cookies()).set(COOKIE, t, { ...options, maxAge: HOURS * 3600 });
}
export async function endSession(db: DB) {
  const t = await token();
  if (t) await db.query("delete from auth.session where hash = $1", [sha(t)]);
  (await cookies()).delete({ name: COOKIE, ...options });
}

const PENDING = "__Host-curvefew-step";
/** Remembers a passkey challenge for five minutes. Each one works once. */
export async function remember(db: DB, challenge: string, kind: object, sameSite: "strict" | "lax" = "strict") {
  const t = secret(18);
  await db.query("insert into auth.challenge values ($1, $2, $3, now() + interval '5 minutes')", [
    sha(t),
    challenge,
    JSON.stringify(kind),
  ]);
  (await cookies()).set(PENDING, t, { ...options, sameSite, maxAge: 300 });
}
export async function recall<K extends { step: string }>(db: DB, step: K["step"]) {
  const t = (await cookies()).get(PENDING)?.value;
  if (!t) return null;
  const { rows } = await db.query<{ challenge: string; kind: string }>(
    "delete from auth.challenge where hash = $1 and expires > now() returning challenge, kind",
    [sha(t)],
  );
  if (!rows[0]) return null;
  const kind = JSON.parse(rows[0].kind) as K;
  return kind.step === step ? { challenge: rows[0].challenge, kind } : null;
}

/** What this session may do about passkeys: it must be fresh, or belong to someone without one who just signed in. */
export async function passkeyRight(db: DB) {
  const { rows } = await db.query<{ person: string; fresh: boolean; has: boolean; new: boolean }>(
    `select s.person, s.confirmed > now() - interval '5 minutes' fresh, exists (select from auth.passkey k where k.person = s.person) has,
     s.expires > now() + make_interval(hours => $2) - interval '5 minutes' "new" from auth.session s where s.hash = $1 and s.expires > now()`,
    [sha((await token()) ?? ""), HOURS],
  );
  const s = rows[0];
  return s ? { person: s.person, has: s.has, ok: s.fresh || (!s.has && s.new) } : null;
}

/** Browsers always say where a request to change something came from. */
export async function sameSite() {
  return (await headers()).get("origin") === site();
}
