"use server";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import { asPerson, type DB, type Person, secret, sha } from "./db";
import { site, token } from "./session";

export type Said = { error?: string; show?: string; confirm?: boolean } | null;
const FRESH = 5 * 60_000;
const label = z
  .string()
  .trim()
  .min(1)
  .max(60)
  .regex(/^[\p{L}\p{N} .'’_-]+$/u);

/** Every change goes through here: signed in, inside one company, and for risky ones confirmed by passkey just now. */
async function change(
  form: FormData,
  need: { owner?: boolean; fresh?: boolean },
  work: (db: DB, me: Person) => Promise<Said>,
): Promise<Said> {
  const project = String(form.get("project") ?? "");
  if (!z.uuid().safeParse(project).success) return { error: "That project doesn’t exist." };
  const said = await asPerson(await token(), project, async (db, me) => {
    if (need.owner && me.role !== "owner") return { error: "Only an owner can do this." };
    if (need.fresh && Date.now() - me.confirmed.getTime() > FRESH) return { confirm: true };
    return work(db, me);
  });
  revalidatePath(`/dashboard/${project}`, "layout");
  return said ?? { error: "You’re signed out. Sign in and try again." };
}

export const pairWatcher = async (_: Said, form: FormData) =>
  change(form, { fresh: true }, async (db, me) => {
    const code = secret(18);
    await db.query("insert into pairing values ($1, $2, $3, now() + interval '15 minutes')", [
      sha(code),
      me.org,
      me.project,
    ]);
    await db.query("select note('made a code to connect a watcher')");
    return { show: `curvefew connect ${code}` };
  });

export const revokeWatcher = async (_: Said, form: FormData) =>
  change(form, { fresh: true }, async (db) => {
    const id = z.uuid().safeParse(form.get("watcher"));
    if (!id.success) return { error: "That watcher doesn’t exist." };
    const { rows } = await db.query<{ name: string }>(
      "update watcher set revoked = now() where id = $1 and revoked is null returning name",
      [id.data],
    );
    if (rows[0]) await db.query("select note($1)", [`disconnected the watcher ${rows[0].name}`]);
    return null;
  });

/** Stopping never asks for anything extra. It has to be quick. */
export const stopCurfew = async (_: Said, form: FormData) =>
  change(form, {}, async (db) => {
    const id = z.uuid().safeParse(form.get("curfew"));
    if (!id.success) return { error: "That window doesn’t exist." };
    const { rowCount } = await db.query(
      "update curfew set stop_asked = now() where id = $1 and closed is null and stop_asked is null",
      [id.data],
    );
    if (rowCount) await db.query("select note('pressed stop on a curfew window')");
    return null;
  });

export const invite = async (_: Said, form: FormData) =>
  change(form, { owner: true, fresh: true }, async (db, me) => {
    const code = secret(18);
    await db.query("insert into invite values ($1, $2, $3, now() + interval '7 days')", [sha(code), me.org, me.person]);
    await db.query("select note('made an invitation')");
    return { show: `${site()}/dashboard#join=${code}` };
  });

export const saveProject = async (_: Said, form: FormData) =>
  change(form, { owner: true, fresh: true }, async (db, me) => {
    const name = label.safeParse(form.get("name"));
    const repo = String(form.get("repository") ?? "").trim();
    if (!name.success) return { error: "Use letters, numbers and spaces in the name." };
    if (repo && !/^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/.test(repo))
      return { error: "Write the repository as owner/name." };
    await db.query("update project set name = $2, repository = $3 where id = $1", [
      me.project,
      name.data,
      repo || null,
    ]);
    await db.query("select note($1)", [`saved the project ${name.data}${repo ? `, linked to ${repo}` : ""}`]);
    return { show: "Saved" };
  });

export async function newProject(_: Said, form: FormData): Promise<Said> {
  let made = "";
  const said = await change(form, { owner: true }, async (db, me) => {
    const { rows } = await db.query<{ n: string }>("select count(*) n from project");
    if (Number(rows[0]?.n) >= 20) return { error: "A team can have 20 projects." };
    const add = await db.query<{ id: string }>(
      "insert into project (org, name) values ($1, 'New server') returning id",
      [me.org],
    );
    made = add.rows[0]?.id ?? "";
    await db.query("select note('added a project')");
    return null;
  });
  if (made) redirect(`/dashboard/${made}/settings`);
  return said;
}

export async function deleteEverything(_: Said, form: FormData): Promise<Said> {
  let gone = false;
  const said = await change(form, { owner: true, fresh: true }, async (db) => {
    const { rows } = await db.query<{ ok: boolean }>("select delete_org($1) ok", [sha((await token()) ?? "")]);
    gone = rows[0]?.ok ?? false;
    return gone ? null : { confirm: true };
  });
  if (gone) redirect("/dashboard");
  return said;
}
