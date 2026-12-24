import { notFound, redirect } from "next/navigation";
import type { ReactNode } from "react";
import { SignOut } from "@/dashboard/Act";
import {
  ClientScreen,
  CurfewsScreen,
  ProofScreen,
  RehearsalScreen,
  RehearsalsScreen,
  SettingsScreen,
  TownScreen,
  UnknownsScreen,
} from "@/dashboard/screens";
import { asPerson } from "@/server/db";
import { fromDatabase } from "@/server/read";
import { sample } from "@/server/sample";
import { token } from "@/server/session";
import type { Head, Source } from "@/server/types";

export const dynamic = "force-dynamic";

const TABS = [
  ["", "Town"],
  ["rehearsals", "Rehearsals"],
  ["curfews", "Curfew windows"],
  ["unknowns", "Unknowns"],
  ["proof", "Proof"],
  ["settings", "Settings"],
] as const;

async function screen(s: Source, at: string[], base: string, isSample: boolean): Promise<ReactNode | null> {
  const [what = "", id] = at;
  const project = s.head.current.id;
  if (at.length > 2) return null;
  switch (what) {
    case "": {
      const town = await s.town();
      const newest = (await s.rehearsals())[0];
      return (
        <TownScreen
          town={town}
          last={newest ? await s.rehearsal(newest.id) : null}
          base={base}
          project={project}
          sample={isSample}
        />
      );
    }
    case "clients": {
      const c = id ? await s.client(id) : null;
      return c && <ClientScreen c={c} />;
    }
    case "rehearsals": {
      if (!id) return <RehearsalsScreen list={await s.rehearsals()} base={base} />;
      const r = await s.rehearsal(id);
      return r && <RehearsalScreen r={r} base={base} />;
    }
    case "curfews":
      return <CurfewsScreen list={await s.curfews()} plans={await s.calendar()} project={project} sample={isSample} />;
    case "unknowns":
      return <UnknownsScreen list={await s.surprises()} days={(await s.town()).days} />;
    case "proof":
      return <ProofScreen list={await s.proofs()} project={project} sample={isSample} />;
    case "settings":
      return (
        <SettingsScreen
          s={await s.settings()}
          name={s.head.current.name}
          project={project}
          owner={s.head.role === "owner"}
          sample={isSample}
        />
      );
  }
  return null;
}

export default async function Page({ params }: { params: Promise<{ project: string; at?: string[] }> }) {
  const { project, at = [] } = await params;
  const base = `/dashboard/${project}`;
  const isSample = project === "sample";
  let view: { head: Head; body: ReactNode | null } | null;
  if (isSample) {
    const s = sample();
    view = { head: s.head, body: await screen(s, at, base, true) };
  } else {
    if (!/^[0-9a-f-]{36}$/.test(project)) notFound();
    view = await asPerson(await token(), project, async (db, me) => {
      const s = await fromDatabase(db, me);
      return { head: s.head, body: await screen(s, at, base, false) };
    });
    if (!view) redirect("/dashboard");
  }
  if (!view.body) notFound();
  const { head } = view;
  const here = at[0] === "clients" ? "" : (at[0] ?? "");
  return (
    <div className="demo dash">
      <nav className="stations" aria-label="Dashboard">
        <ol>
          {TABS.map(([path, name]) => (
            <li key={path}>
              <a href={path ? `${base}/${path}` : base} aria-current={here === path ? "page" : undefined}>
                {name}
              </a>
            </li>
          ))}
        </ol>
        {isSample ? (
          <p>
            This is a sample. The programs and results are real. The shop and its traffic are made up.{" "}
            <a href="/dashboard">Start your own</a>
          </p>
        ) : (
          <p>
            {head.org}
            {head.projects.length > 1 &&
              head.projects.map((p) => (
                <a key={p.id} href={`/dashboard/${p.id}`} aria-current={p.id === head.current.id ? "true" : undefined}>
                  {p.name}
                </a>
              ))}
            <SignOut />
          </p>
        )}
      </nav>
      <main id="content" className="station">
        {view.body}
      </main>
    </div>
  );
}
