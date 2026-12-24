import { createHash, createPublicKey, type KeyObject, verify } from "node:crypto";
import { type DB, tx } from "./db";

/**
 * Checks requests from watchers. They follow RFC 9421 (HTTP Message Signatures) and carry two signatures over
 * the same parts, Ed25519 and ML-DSA-65. Both must hold.
 */
const MAX_BODY = 2 << 20;
const PARTS = '("@method" "@target-uri" "content-digest")';
const PARAMS =
  /^\("@method" "@target-uri" "content-digest"\);created=(\d{10});nonce="([A-Za-z0-9_-]{16,64})";keyid="([0-9a-f]{16})";alg="(ed25519|ml-dsa-65)"$/;

export type PublicKeys = { ed25519: string; mldsa65: string };
const raw = (prefix: string, b64: string, size: number): KeyObject => {
  const key = Buffer.from(b64, "base64");
  if (key.length !== size) throw new Error("wrong key size");
  return createPublicKey({ key: Buffer.concat([Buffer.from(prefix, "hex"), key]), format: "der", type: "spki" });
};
export const keyId = (k: PublicKeys) =>
  createHash("sha256").update(`${k.ed25519}|${k.mldsa65}`).digest("hex").slice(0, 16);

export type Refusal = { status: number; error: string };
const no = (error: string, status = 401): Refusal => ({ status, error });
export const isRefusal = (x: unknown): x is Refusal =>
  typeof x === "object" && x !== null && "error" in x && "status" in x;

export async function readBody(request: Request): Promise<Buffer | Refusal> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (!request.body) return no("the request is empty", 400);
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) return no("the request is too large", 413);
  for await (const c of request.body as unknown as AsyncIterable<Uint8Array>) {
    size += c.length;
    if (size > MAX_BODY) return no("the request is too large", 413);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

type Signed = { key: string; nonce: string; body: unknown };

export async function checkSigned(
  request: Request,
  find: (keyid: string, body: unknown) => Promise<PublicKeys | null>,
): Promise<Signed | Refusal> {
  const body = await readBody(request);
  if (isRefusal(body)) return body;
  const digest = `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
  if (request.headers.get("content-digest") !== digest) return no("the content digest is wrong");

  const pick = (header: string | null, label: string) => {
    for (const part of (header ?? "").split(", "))
      if (part.startsWith(`${label}=`)) return part.slice(label.length + 1);
    return "";
  };
  const input = request.headers.get("signature-input");
  const sigs = request.headers.get("signature");
  const url = new URL(request.url);
  const target = `${process.env.SITE_URL ?? "https://curvefew.vercel.app"}${url.pathname}${url.search}`;
  const read = (label: string, alg: string) => {
    const params = pick(input, label);
    const m = PARAMS.exec(params);
    const s = /^:([A-Za-z0-9+/=]+):$/.exec(pick(sigs, label));
    if (!m || !s || m[4] !== alg) return null;
    const base = `"@method": ${request.method}\n"@target-uri": ${target}\n"content-digest": ${digest}\n"@signature-params": ${params}`;
    return {
      created: Number(m[1]),
      nonce: m[2] ?? "",
      key: m[3] ?? "",
      sig: Buffer.from(s[1] ?? "", "base64"),
      base: Buffer.from(base),
    };
  };
  const ed = read("ed", "ed25519");
  const pq = read("pq", "ml-dsa-65");
  if (!ed || !pq) return no(`send two signatures over ${PARTS}`);
  if (ed.key !== pq.key || ed.nonce !== pq.nonce || ed.created !== pq.created)
    return no("the two signatures do not match");
  if (Math.abs(Date.now() / 1000 - ed.created) > 300)
    return no("the request is too old, or this computer’s clock is wrong");

  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8"));
  } catch {
    return no("the request is not JSON", 400);
  }
  const keys = await find(ed.key, parsed);
  if (!keys) return no("this watcher is not connected. Connect it again");
  let ok = false;
  try {
    ok =
      keyId(keys) === ed.key &&
      verify(null, ed.base, raw("302a300506032b6570032100", keys.ed25519, 32), ed.sig) &&
      verify(null, pq.base, raw("308207b2300b0609608648016503040312038207a100", keys.mldsa65, 1952), pq.sig);
  } catch {
    ok = false;
  }
  return ok ? { key: ed.key, nonce: ed.nonce, body: parsed } : no("a signature does not hold");
}

export type Watcher = { watcher: string; org: string; project: string; batch: string };

/** Runs work as the watcher that signed the request. */
export async function asWatcher<T>(request: Request, work: (db: DB, w: Watcher, body: unknown) => Promise<T>) {
  const s = await checkSigned(request, (k) =>
    tx(async (db) => (await db.query<PublicKeys>("select * from watcher_key($1)", [k])).rows[0] ?? null),
  );
  if (isRefusal(s)) return s;
  return tx(async (db) => {
    const { rows } = await db.query<Watcher>("select * from enter_watcher($1, $2)", [s.key, s.nonce]);
    return rows[0] ? work(db, rows[0], s.body) : no("this request was already used");
  });
}
