export type Kind = "fine" | "extra-trip" | "weaker" | "locked-out" | "still-out" | "unknown";
export type Outcome = {
  ok: boolean;
  retry?: boolean;
  why?: string;
  version?: number;
  cipher?: number;
  group?: number;
  cert?: string;
  kex?: string; // SSH
};
export type Change = { kind: string; value: string };

const GROUPS: Record<number, string> = {
  4588: "X25519MLKEM768",
  4587: "SecP256r1MLKEM768",
  4589: "SecP384r1MLKEM1024",
  29: "X25519",
  23: "P-256",
  24: "P-384",
  25: "P-521",
  30: "X448",
};
const VERSIONS: Record<number, string> = { 769: "TLS 1.0", 770: "TLS 1.1", 771: "TLS 1.2", 772: "TLS 1.3" };

export function say(o: Outcome): string {
  if (!o.ok) return "Refused";
  if (o.kex) return `SSH, ${o.kex.split("@")[0]}`;
  const g = o.group ? (GROUPS[o.group] ?? "other") : "RSA";
  return `${VERSIONS[o.version ?? 0] ?? "TLS"}, ${g}`;
}
export const isQuantum = (o: Outcome) =>
  o.group === 4588 || o.group === 4587 || o.group === 4589 || /^(mlkem|sntrup)/.test(o.kex ?? "");

const CERTS: Record<string, string> = {
  p256: "P-256",
  p384: "P-384",
  rsa2048: "RSA 2048",
  rsa3072: "RSA 3072",
  rsa4096: "RSA 4096",
  mldsa65: "ML-DSA-65",
};
export function sayChange(c: Change): string {
  switch (c.kind) {
    case "version":
      return `allow ${c.value}`;
    case "group":
      return `add ${c.value} to ssl_ecdh_curve`;
    case "certificate":
      return `also serve a ${CERTS[c.value] ?? c.value} certificate`;
    case "cipher":
      return `add the cipher ${c.value}`;
    case "ssh-kex":
      return `add ${c.value} to KexAlgorithms`;
    case "ssh-host-key":
      return `offer a host key for ${c.value}`;
    case "ssh-cipher":
      return `add ${c.value} to Ciphers`;
    case "ssh-mac":
      return `add ${c.value} to MACs`;
  }
  return "add @SECLEVEL=0 to ssl_ciphers";
}
