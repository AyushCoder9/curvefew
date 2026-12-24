import type { Report } from "./inputs";

export type ClientRow = {
  hash: string;
  name: string;
  seen: number;
  finished: number;
  first: string;
  last: string;
  partners: number;
};
export type Day = { day: string; seen: number; fresh: number };
export type Town = { clients: ClientRow[]; days: Day[] };
export type OneClient = ClientRow & {
  shape: unknown;
  partial: boolean;
  days: { day: string; seen: number }[];
  who: { who: string; seen: number }[];
};
export type Surprise = { day: string; share: number };
export type RehearsalRow = {
  id: string;
  site: string;
  server: string;
  headline: string;
  blocked: boolean;
  source: string;
  at: string;
  counts: Report["counts"];
};
export type Rehearsal = RehearsalRow & { rows: Report["rows"]; proof: string | null };
export type Curfew = {
  id: string;
  watcher: string;
  opened: string;
  ends: string;
  closed: string | null;
  why: string;
  known: number;
  tried: number;
  passed: number;
  failed: number;
  bet: number;
  stopAsked: boolean;
  silent: boolean;
};
export type Planned = { id: string; kind: "window" | "freeze"; starts: string; ends: string; note: string };
export type Proof = { id: string; name: string; digest: string; key: string; at: string };
export type Settings = {
  repository: string | null;
  watchers: { id: string; name: string; key: string; lastSeen: string | null; revoked: boolean }[];
  members: { name: string; role: string }[];
  audit: { n: number; at: string; who: string; what: string }[];
  auditOk: boolean;
};
export type Project = { id: string; name: string };
export type Head = { me: string; role: "owner" | "member"; org: string; projects: Project[]; current: Project };

/** What a screen needs. The database and the sample both provide it. */
export type Source = {
  head: Head;
  town(): Promise<Town>;
  client(hash: string): Promise<OneClient | null>;
  surprises(): Promise<Surprise[]>;
  rehearsals(): Promise<RehearsalRow[]>;
  rehearsal(id: string): Promise<Rehearsal | null>;
  curfews(): Promise<Curfew[]>;
  /** What is planned from today on, and freezes that are running. */
  calendar(): Promise<Planned[]>;
  proofs(): Promise<Proof[]>;
  settings(): Promise<Settings>;
};
