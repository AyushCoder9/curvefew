import { createHash, randomBytes } from "node:crypto";
import pg from "pg";

let pool: pg.Pool | undefined;
function connect() {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("DATABASE_URL is not set");
  pool ??= new pg.Pool({ connectionString: url, max: 4, idleTimeoutMillis: 10_000, connectionTimeoutMillis: 8_000 });
  return pool;
}

export type DB = pg.PoolClient;
export const sha = (v: string | Buffer) => createHash("sha256").update(v).digest();
export const secret = (bytes = 32) => randomBytes(bytes).toString("base64url");

/** Everything runs in a transaction, because the company chosen by a door only lasts for one. */
export async function tx<T>(work: (db: DB) => Promise<T>): Promise<T> {
  const db = await connect().connect();
  let broken: Error | undefined;
  try {
    await db.query("begin");
    const out = await work(db);
    await db.query("commit");
    return out;
  } catch (e) {
    await db.query("rollback").catch((r: Error) => {
      broken = r;
    });
    throw e;
  } finally {
    db.release(broken);
  }
}

export type Person = {
  person: string;
  name: string;
  org: string;
  project: string;
  role: "owner" | "member";
  confirmed: Date;
};

/** Opens the door for a signed-in person. Without a valid session, work never runs. */
export function asPerson<T>(
  token: string | undefined,
  project: string | null,
  work: (db: DB, me: Person) => Promise<T>,
) {
  if (!token) return Promise.resolve(null);
  return tx(async (db) => {
    const { rows } = await db.query<Person>("select * from enter_person($1, $2)", [sha(token), project]);
    return rows[0] ? work(db, rows[0]) : null;
  });
}

/** True while key has been used fewer than most times in the last few minutes. */
export async function allowed(key: string, most: number, minutes = 5) {
  const slot = Math.floor(Date.now() / 60_000);
  const salt = `${process.env.SITE_SECRET ?? ""}|${new Date().toISOString().slice(0, 10)}|${key}`;
  const k = sha(salt).toString("base64url");
  return tx(async (db) => {
    await db.query("insert into auth.hit values ($1, $2) on conflict (key, slot) do update set n = auth.hit.n + 1", [
      k,
      slot,
    ]);
    const { rows } = await db.query<{ n: string }>("select sum(n) n from auth.hit where key = $1 and slot > $2", [
      k,
      slot - minutes,
    ]);
    return Number(rows[0]?.n ?? 0) <= most;
  });
}

export const address = (h: Headers) => h.get("x-real-ip") ?? h.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "none";
