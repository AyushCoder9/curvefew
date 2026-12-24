"use client";
import { useEffect, useId, useState } from "react";
import { flow, join, signIn, step, withGithub } from "./passkey";

const PROBLEMS: Record<string, string> = {
  busy: "Too many tries. Wait a few minutes.",
  late: "That took too long, or was started in another browser. Try again.",
  declined: "GitHub sign-in was cancelled.",
  github: "GitHub didn’t confirm who you are. Try again.",
  invite: "That invitation was used already, or has run out. Ask for a new one.",
  member: "You already have a team here, so this invitation can’t be used with that GitHub account.",
};

export function SignIn({ github, problem }: { github: boolean; problem?: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState((problem && PROBLEMS[problem]) || "");
  const [recovery, setRecovery] = useState("");
  const [invite, setInvite] = useState<string | null>(null);
  const [lost, setLost] = useState(false);
  const name = useId();
  const code = useId();
  useEffect(() => {
    // The invitation is after the #, which browsers never send, so it stays out of every log.
    const m = /^#join=([A-Za-z0-9_-]+)$/.exec(location.hash);
    if (m?.[1]) {
      setInvite(m[1]);
      history.replaceState(null, "", location.pathname);
    }
  }, []);
  const go = async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    const r = await flow(work);
    setBusy(false);
    if (r.error) return setError(r.error);
    const got = (r.ok as { recovery?: string }).recovery;
    if (got) setRecovery(got);
    else location.assign("/dashboard");
  };

  if (recovery)
    return (
      <>
        <h1>Save this recovery code</h1>
        <p>
          It is the only way back in if you lose your passkey. We can’t show it again, because we only keep a scrambled
          copy.
        </p>
        <pre className="codebox">{recovery}</pre>
        <p>
          <a className="button" href="/dashboard">
            I’ve saved it
          </a>
        </p>
      </>
    );
  return (
    <>
      <h1>{invite ? "Join your team" : "Share what you find with your team"}</h1>
      <p>
        The dashboard keeps your clients, rehearsals and curfew windows in one place. You don’t need an account to use
        Curvefew itself.
      </p>
      <p className="go">
        <a className="button" href="/dashboard/sample">
          Look around a sample
        </a>
      </p>
      {error && (
        <p className="problem" role="alert">
          {error}
        </p>
      )}
      <div className="doorway">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const n = String(new FormData(e.currentTarget).get("name") ?? "");
            go(() => join(n, invite));
          }}
        >
          <h2>{invite ? "I’m new here" : "Start a team"}</h2>
          <label htmlFor={name}>Your name</label>
          <input id={name} name="name" required maxLength={60} autoComplete="name" />
          <p>
            You’ll use a passkey: your fingerprint, face or device PIN. There is no password, and we don’t ask for your
            email.
          </p>
          <button type="submit" className="plain" disabled={busy}>
            Create a passkey
          </button>
          {github && (
            <p>
              Or{" "}
              <button type="button" className="linkish" disabled={busy} onClick={() => go(() => withGithub(invite))}>
                {invite ? "join with GitHub" : "start with GitHub"}
              </button>
              . It only tells us your public name.
            </p>
          )}
        </form>
        <div>
          <h2>I’ve been here before</h2>
          <button type="button" className="plain" disabled={busy} onClick={() => go(signIn)}>
            Sign in with a passkey
          </button>
          {github && (
            <button type="button" className="plain" disabled={busy} onClick={() => go(() => withGithub(null))}>
              Sign in with GitHub
            </button>
          )}
          {!lost ? (
            <p>
              <button type="button" className="linkish" onClick={() => setLost(true)}>
                I lost my passkey
              </button>
            </p>
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const c = String(new FormData(e.currentTarget).get("code") ?? "");
                go(() => step("recover", { code: c }));
              }}
            >
              <label htmlFor={code}>Recovery code</label>
              <input id={code} name="code" required maxLength={60} autoComplete="off" spellCheck={false} />
              <button type="submit" className="plain" disabled={busy}>
                Use the code
              </button>
            </form>
          )}
        </div>
      </div>
    </>
  );
}
