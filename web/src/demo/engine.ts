"use client";
import { useCallback, useEffect, useRef, useState } from "react";

import type { Change, Kind, Outcome } from "./words";

export type { Change, Kind, Outcome };
export type Row = {
  id: string;
  name: string;
  family: string;
  kind: Kind;
  losses?: string[];
  before: Outcome;
  after: Outcome;
  reason?: string;
  fix?: Change[];
  advice?: string;
};
export type Report = {
  site: string;
  headline: string;
  counts: Partial<Record<Kind, number>>;
  rows: Row[];
  notes?: { line: number; text: string }[];
  blocked: boolean;
};
export type Program = {
  id: string;
  name: string;
  family: string;
  versions: string[];
  groups: string[];
  signatures: string[];
  ciphers: string[];
  keysSent: string[];
};
export type Envelope = { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] };
export type PublicKey = { ed25519: string; mldsa65: string };

export type Filled = {
  lines?: number;
  packets?: number;
  connections: number;
  skipped: number;
  kinds: { name: string; count: number }[];
};
export type Day = {
  programs: string[];
  tries: { m: number; p: number; ok: boolean; bet: number }[];
  /** Minute the gate closed itself, or 0. */
  closed: number;
  allAtOnce: number;
  clients: number;
  opens: number;
};

type Calls = {
  programs: { in: null; out: Program[] };
  rehearse: {
    in: { before: string; after: string; own?: boolean };
    out: { report: Report; comment: string; unused: Change[] | null };
  };
  ssh: { in: { before: string; after: string }; out: { report: Report; comment: string; unused: Change[] | null } };
  confirm: { in: { before: string; after: string }; out: { asked: number; agreed: number; ms: number } };
  strictest: {
    in: { before: string; allowed: number };
    out: {
      versions: string[];
      groups: string[];
      ciphers: string[] | null;
      ciphersBefore: number;
      tried: number;
      lost: number;
      ms: number;
      report: Report;
    };
  };
  sign: { in: { settings: string; results: unknown }; out: { envelope: Envelope; public: PublicKey; keyId: string } };
  fill: { in: string; out: Filled };
  ring: { in: { before: string; after: string; allowed: number }; out: Day };
  attack: {
    in: { before: string; after: string; name: string };
    out: { comment: string; blocked: boolean; shown: string };
  };
  damage: { in: null; out: { total: number; refused: number; read: number } };
  check: { in: { envelope: Envelope; public: PublicKey }; out: unknown };
};
export type Call = <K extends keyof Calls>(name: K, arg: Calls[K]["in"]) => Promise<Calls[K]["out"]>;

type Reply = { ready?: true; failed?: string; id?: number; reply?: { ok?: unknown; error?: string } };

/** The Go engine in a worker. Calls made before it is ready simply wait. */
export function useEngine() {
  const worker = useRef<Worker | null>(null);
  const open = useRef(new Map<number, { done: (v: never) => void; fail: (e: Error) => void }>());
  const next = useRef(0);
  const [state, setState] = useState<"loading" | "ready" | "failed">("loading");

  useEffect(() => {
    const w = new Worker("/engine/worker.js");
    worker.current = w;
    w.onmessage = (e: MessageEvent<Reply>) => {
      const m = e.data;
      if (m.ready) setState("ready");
      if (m.failed) setState("failed");
      if (m.id === undefined) return;
      const p = open.current.get(m.id);
      open.current.delete(m.id);
      if (m.reply?.error) p?.fail(new Error(m.reply.error));
      else p?.done(m.reply?.ok as never);
    };
    w.onerror = () => setState("failed");
    const waiting = open.current;
    return () => {
      w.terminate();
      waiting.clear();
      worker.current = null;
    };
  }, []);

  const call = useCallback<Call>(
    (name, arg) =>
      new Promise((done, fail) => {
        const id = next.current++;
        open.current.set(id, { done, fail });
        worker.current?.postMessage({ id, call: name, arg });
      }),
    [],
  );
  return { call, state };
}
