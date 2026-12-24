import { timingSafeEqual } from "node:crypto";
import { redirect } from "next/navigation";
import { address, allowed, sha, tx } from "@/server/db";
import { type Github, whoIs } from "@/server/oauth";
import { recall, site, startSession } from "@/server/session";

export const dynamic = "force-dynamic";
const back = (problem: string): never => redirect(`${site()}/dashboard${problem && `?problem=${problem}`}`);

/** GitHub sends people back here. Only the browser that started, with the number it was given, gets in. */
export async function GET(request: Request) {
  const q = new URL(request.url).searchParams;
  if (!(await allowed(`github ${address(request.headers)}`, 30))) back("busy");
  const r = await tx((db) => recall<Github>(db, "github"));
  if (!r || !timingSafeEqual(sha(q.get("state") ?? ""), sha(r.challenge))) return back("late");
  if (q.has("error")) back("declined");
  const who = await whoIs(q.get("code") ?? "", r.kind.verifier);
  if (!who) return back("github");
  const problem = await tx(async (db) => {
    const { rows } = await db.query<{ person: string }>("select person from auth.github where id = $1", [who.id]);
    let person = rows[0]?.person;
    if (person && r.kind.invite) return "member";
    if (!person) {
      const made = await db.query<{ id: string }>("select new_person($1, null, $2) id", [
        who.name,
        r.kind.invite ? sha(r.kind.invite) : null,
      ]);
      person = made.rows[0]?.id ?? "";
      await db.query("insert into auth.github (id, person) values ($1, $2)", [who.id, person]);
    }
    // GitHub doesn't tell us that it asked for a password or key just now, so this doesn't unlock risky changes.
    await startSession(db, person, false);
    return "";
  }).catch((e: Error) => {
    if (e.message === "invite") return "invite";
    console.error("github", e.message);
    return "github";
  });
  return back(problem);
}
