import { createHash, createPublicKey, verify } from "node:crypto";
import { keyId, type PublicKeys } from "./signed";

export type Record_ = {
  payloadType: string;
  payload: string;
  signatures: { keyid: string; sig: string }[];
  publicKey: PublicKeys;
};

/** Checks both signatures on a signed rehearsal. Returns what it is about, or null. */
export function readRecord(r: Record_) {
  try {
    const body = Buffer.from(r.payload, "base64");
    const msg = Buffer.concat([
      Buffer.from(`DSSEv1 ${Buffer.byteLength(r.payloadType)} ${r.payloadType} ${body.length} `),
      body,
    ]);
    const id = keyId(r.publicKey);
    const key = (prefix: string, b64: string) =>
      createPublicKey({
        key: Buffer.concat([Buffer.from(prefix, "hex"), Buffer.from(b64, "base64")]),
        format: "der",
        type: "spki",
      });
    const sig = (kind: string) =>
      Buffer.from(r.signatures.find((s) => s.keyid === `${kind}:${id}`)?.sig ?? "", "base64");
    if (!verify(null, msg, key("302a300506032b6570032100", r.publicKey.ed25519), sig("ed25519"))) return null;
    if (!verify(null, msg, key("308207b2300b0609608648016503040312038207a100", r.publicKey.mldsa65), sig("mldsa65")))
      return null;
    const s = JSON.parse(body.toString("utf8")) as { subject: { name: string; digest: { sha256: string } }[] };
    const about = s.subject[0];
    if (!about || !/^[0-9a-f]{64}$/.test(about.digest.sha256)) return null;
    return { key: id, name: about.name.replace(/[^0-9A-Za-z .\-_/]/g, "?").slice(0, 80), digest: about.digest.sha256 };
  } catch {
    return null;
  }
}
export const digestOf = (s: string) => createHash("sha256").update(s).digest("hex");
