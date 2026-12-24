import { z } from "zod";

const count = z.number().int().min(0).max(1e12);
const u16 = z.number().int().min(0).max(65535);
/** The same rule the program uses before showing text that a stranger may have written. */
const clean = (most: number) =>
  z
    .string()
    .max(2000)
    .transform((s) =>
      s
        .replace(/[^0-9A-Za-z .\-_/+():,’']/g, "?")
        .replaceAll("://", ":??")
        .slice(0, most)
        .trim(),
    );
const b64 = z
  .string()
  .max(400)
  .regex(/^[A-Za-z0-9+/]*={0,2}$/);

const algorithms = z.array(z.string().regex(/^[A-Za-z0-9@.:_+-]{1,64}$/)).max(256);
const back = z.strictObject({ ciphers: algorithms, macs: algorithms });
const overSSH = z.strictObject({
  ssh: z.strictObject({
    software: z
      .string()
      .regex(/^[A-Za-z0-9/:_.-]{1,40}$/)
      .optional(),
    kex: algorithms,
    hostKeys: algorithms,
    ciphers: algorithms,
    macs: algorithms,
    back: back.optional(),
  }),
});
const overTLS = z.strictObject({
  rec: u16,
  ver: u16,
  sid: z.number().int().min(0).max(32),
  ciphers: z.array(u16).max(512),
  comp: b64.nullable(),
  hasExt: z.boolean(),
  exts: z
    .array(
      z.strictObject({
        t: u16,
        l: z.array(u16).max(256).optional(),
        b: b64.optional(),
        s: z.array(z.string().max(20)).max(16).optional(),
        n: z.number().int().min(0).max(65535).optional(),
      }),
    )
    .max(128)
    .nullable(),
});
export const shape = z.union([overTLS, overSSH]);
export const pair = z.strictObject({
  code: z.string().regex(/^[A-Za-z0-9_-]{16,64}$/),
  name: clean(60).pipe(z.string().min(1)),
  ed25519: z.string().length(44),
  mldsa65: z.string().length(2604),
});
export const sightings = z.strictObject({
  batch: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  rows: z
    .array(
      z.strictObject({
        day: z.iso.date(),
        hash: z.string().regex(/^[0-9a-f]{16}$/),
        name: clean(80),
        shape,
        partial: z.boolean().default(false),
        who: z
          .string()
          .regex(/^[0-9a-f]{0,18}$/)
          .default(""),
        seen: count,
        finished: count,
      }),
    )
    .max(1000),
});
const outcome = z.looseObject({ ok: z.boolean() });
const report = z.object({
  site: clean(80),
  server: clean(80),
  headline: clean(200),
  counts: z.partialRecord(z.enum(["fine", "extra-trip", "weaker", "locked-out", "still-out", "unknown"]), count),
  blocked: z.boolean(),
  rows: z
    .array(
      z.object({
        id: z.string().max(32),
        name: clean(80),
        family: clean(40).optional(),
        kind: z.enum(["fine", "extra-trip", "weaker", "locked-out", "still-out", "unknown"]),
        before: outcome,
        after: outcome,
        evidence: clean(40).optional(),
        reason: clean(300).optional(),
        fix: z
          .array(z.object({ kind: clean(20), value: clean(80) }))
          .max(12)
          .nullish(),
      }),
    )
    .max(5000),
});
export const rehearsals = z.strictObject({
  project: z.uuid().optional(),
  reports: z.array(report).min(1).max(40),
  record: z
    .strictObject({
      payloadType: z.string().max(100),
      payload: z.string().max(1 << 20),
      signatures: z.array(z.strictObject({ keyid: z.string().max(100), sig: z.string().max(6000) })).length(2),
      publicKey: z.strictObject({ ed25519: z.string().length(44), mldsa65: z.string().length(2604) }),
    })
    .optional(),
});
export type Report = z.infer<typeof report>;
export const curfew = z.strictObject({
  id: z.uuid(),
  ends: z.iso.datetime(),
  closed: z.boolean(),
  why: clean(100),
  known: count,
  tried: count,
  passed: count,
  failed: count,
  bet: z.number().min(0).max(1e300),
  anyway: z.boolean().default(false), // the person at the gate chose to ignore freeze days
});
