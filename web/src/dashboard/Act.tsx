"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, startTransition, useActionState, useEffect, useRef, useState } from "react";
import type { Said } from "@/server/actions";
import { addPasskey, flow, signIn, step } from "./passkey";

/** A form for one change. If the server wants it confirmed, it asks for the passkey and sends the form again. */
export function Act({
  action,
  project,
  button,
  danger = false,
  children,
  hidden = {},
}: {
  action: (was: Said, form: FormData) => Promise<Said>;
  project: string;
  button: string;
  danger?: boolean;
  children?: ReactNode;
  hidden?: Record<string, string>;
}) {
  const [said, send, busy] = useActionState(action, null);
  const [error, setError] = useState("");
  const last = useRef<FormData | null>(null);
  const router = useRouter();
  useEffect(() => {
    if (!said?.confirm || !last.current) return;
    const form = last.current;
    last.current = null;
    flow(signIn).then((r) => {
      if (r.error) setError(r.error);
      else startTransition(() => send(form));
    });
  }, [said, send]);
  useEffect(() => {
    if (said && !said.confirm && !said.error) router.refresh();
  }, [said, router]);
  return (
    <form
      className="act"
      action={(form) => {
        setError("");
        last.current = form;
        send(form);
      }}
    >
      <input type="hidden" name="project" value={project} />
      {Object.entries(hidden).map(([k, v]) => (
        <input key={k} type="hidden" name={k} value={v} />
      ))}
      {children}
      <button type="submit" className={danger ? "plain danger" : "plain"} disabled={busy}>
        {busy ? "One moment…" : button}
      </button>
      {(said?.error || error) && (
        <p className="problem" role="alert">
          {said?.error || error}
        </p>
      )}
      {said?.show && (
        <output className={said.show.includes(" ") || said.show.includes("/") ? "codebox" : ""}>{said.show}</output>
      )}
    </form>
  );
}

/** Keeps a live window up to date. */
export function Live({ every }: { every: number }) {
  const router = useRouter();
  useEffect(() => {
    const t = setInterval(() => document.visibilityState === "visible" && router.refresh(), every);
    return () => clearInterval(t);
  }, [router, every]);
  return null;
}

export function SignOut() {
  return (
    <button
      type="button"
      className="linkish"
      onClick={() => flow(() => step("out")).then(() => location.assign("/dashboard"))}
    >
      Sign out
    </button>
  );
}
export function AddPasskey() {
  const [said, setSaid] = useState("");
  return (
    <p>
      <button
        type="button"
        className="plain"
        onClick={() => flow(addPasskey).then((r) => setSaid(r.error ?? "Added. You can sign in with either one."))}
      >
        Add another passkey
      </button>{" "}
      <span aria-live="polite">{said}</span>
    </p>
  );
}
