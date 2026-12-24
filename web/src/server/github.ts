import { createRemoteJWKSet, jwtVerify } from "jose";

const ISSUER = "https://token.actions.githubusercontent.com";
const keys = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks`));

/** Reads GitHub's own short-lived identity token, so a check needs no stored secret. Returns the repository. */
export async function repositoryOf(token: string, from: typeof keys | Parameters<typeof jwtVerify>[1] = keys) {
  try {
    const { payload } = await jwtVerify(token, from as typeof keys, {
      issuer: ISSUER,
      audience: process.env.SITE_URL ?? "https://curvefew.vercel.app",
      algorithms: ["RS256"],
      maxTokenAge: "10 minutes",
    });
    // A pull request from a fork may not write results for the real repository.
    if (typeof payload.repository !== "string") return null;
    if (payload.event_name === "pull_request_target") return null;
    return payload.repository;
  } catch {
    return null;
  }
}
