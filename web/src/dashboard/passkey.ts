import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

export async function step<T>(name: string, body: object = {}): Promise<T> {
  const r = await fetch(`/api/auth/${name}`, { method: "POST", body: JSON.stringify(body) });
  const said = await r.json().catch(() => ({ error: "The site didn’t answer. Try again." }));
  if (!r.ok) throw new Error(said.error ?? "That didn’t work. Try again.");
  return said;
}
const friendly = (e: unknown) =>
  e instanceof Error && e.name === "NotAllowedError"
    ? "The passkey window was closed, or it ran out of time. Try again."
    : e instanceof Error
      ? e.message
      : "That didn’t work. Try again.";

/** Runs one passkey flow and turns every failure into a sentence. */
export async function flow<T>(
  work: () => Promise<T>,
): Promise<{ ok: T; error?: undefined } | { ok?: undefined; error: string }> {
  try {
    return { ok: await work() };
  } catch (e) {
    return { error: friendly(e) };
  }
}
export async function signIn() {
  const optionsJSON = await step<Parameters<typeof startAuthentication>[0]["optionsJSON"]>("in");
  return step("signed-in", { response: await startAuthentication({ optionsJSON }) });
}
export async function join(name: string, invite: string | null) {
  const optionsJSON = await step<Parameters<typeof startRegistration>[0]["optionsJSON"]>("join", { name, invite });
  return step<{ recovery: string }>("joined", { response: await startRegistration({ optionsJSON }) });
}
export async function addPasskey() {
  type Options = Parameters<typeof startRegistration>[0]["optionsJSON"];
  let optionsJSON = await step<Options | { confirm: true }>("add");
  if ("confirm" in optionsJSON) {
    await signIn(); // the passkey they already have
    optionsJSON = await step<Options>("add");
  }
  return step("added", { response: await startRegistration({ optionsJSON: optionsJSON as Options }) });
}
/** Leaves for GitHub. It comes back to /api/github/back. */
export async function withGithub(invite: string | null) {
  location.assign((await step<{ url: string }>("github", { invite })).url);
  return new Promise(() => {}); // stay busy until the page is gone
}
