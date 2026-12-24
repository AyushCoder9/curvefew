import { createHash } from "node:crypto";
import { site } from "./session";

/** Sign in with GitHub (OAuth with PKCE). We ask for no permissions, so GitHub only tells us what is public. */
export type Github = { step: "github"; verifier: string; invite: string | null };

const web = () => process.env.GITHUB_URL ?? "https://github.com";
const api = () => process.env.GITHUB_API ?? "https://api.github.com";
const id = () => process.env.GITHUB_CLIENT_ID;
const secret = () => process.env.GITHUB_CLIENT_SECRET;
export const hasGithub = () => !!id() && !!secret();
const callback = () => `${site()}/api/github/back`;

export function askGithub(state: string, verifier: string) {
  const u = new URL("/login/oauth/authorize", web());
  u.search = new URLSearchParams({
    client_id: id() ?? "",
    redirect_uri: callback(),
    state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  }).toString();
  return u.href;
}

/** Trades the code for a person. The access token is given up straight away and never stored. */
export async function whoIs(code: string, verifier: string): Promise<{ id: number; name: string } | null> {
  const json = { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "curvefew" };
  const wait = () => ({ signal: AbortSignal.timeout(8_000), redirect: "error", cache: "no-store" }) as const;
  try {
    const r = await fetch(`${web()}/login/oauth/access_token`, {
      ...wait(),
      method: "POST",
      headers: json,
      body: JSON.stringify({
        client_id: id(),
        client_secret: secret(),
        code,
        redirect_uri: callback(),
        code_verifier: verifier,
      }),
    });
    const { access_token: token } = (await r.json()) as { access_token?: string };
    if (!token) return null;
    const me = await fetch(`${api()}/user`, { ...wait(), headers: { ...json, Authorization: `Bearer ${token}` } });
    const user = (await me.json()) as { id?: unknown; login?: unknown; name?: unknown };
    await fetch(`${api()}/applications/${id()}/token`, {
      ...wait(),
      method: "DELETE",
      headers: { ...json, Authorization: `Basic ${Buffer.from(`${id()}:${secret()}`).toString("base64")}` },
      body: JSON.stringify({ access_token: token }),
    }).catch(() => {});
    if (!me.ok || !Number.isSafeInteger(user.id)) return null;
    const plain = (v: unknown) =>
      String(v ?? "")
        .replace(/[^\p{L}\p{N} .'’_-]/gu, "")
        .trim()
        .slice(0, 60);
    return { id: user.id as number, name: plain(user.name) || plain(user.login) || "Someone" };
  } catch {
    return null;
  }
}
