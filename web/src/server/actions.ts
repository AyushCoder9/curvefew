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
    if (need.fresh && Date.now() - me.confirmed.getTime() > FRESH) {
      const { rowCount } = await db.query("select from auth.passkey where person = $1", [me.person]);
      if (!rowCount) return { error: "This needs a passkey. Add one under “People” in Settings, then try again." };
      return { confirm: true };
    }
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

const day = z.iso.date();
const MONTHS_AHEAD = 13;
/** Plans a window, or marks days without any. A plan is a note for people. Only the command line opens a window. */
export const plan = async (_: Said, form: FormData) =>
  change(form, {}, async (db, me) => {
    const kind = form.get("kind") === "freeze" ? "freeze" : "window";
    const note = z.string().trim().min(1).max(120).safeParse(form.get("note"));
    const from = day.safeParse(form.get("from"));
    if (!note.success || !from.success) return { error: "Fill in the date and what it is about." };
    let [starts, ends] = [new Date(`${from.data}T00:00:00Z`), new Date(`${from.data}T00:00:00Z`)];
    if (kind === "window") {
      const at = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(String(form.get("at") ?? ""));
      const minutes = Number(form.get("minutes"));
      if (!at || !(minutes >= 1 && minutes <= 1440)) return { error: "Give a start time and a length up to 24 hours." };
      starts = new Date(starts.getTime() + (Number(at[1]) * 60 + Number(at[2])) * 60_000);
      ends = new Date(starts.getTime() + minutes * 60_000);
    } else {
      const to = day.safeParse(form.get("to") || from.data);
      if (!to.success || to.data < from.data) return { error: "The last day must not be before the first." };
      ends = new Date(Date.parse(`${to.data}T00:00:00Z`) + 864e5);
    }
    if (ends.getTime() < Date.now()) return { error: "That is in the past." };
    if (ends.getTime() > Date.now() + MONTHS_AHEAD * 31 * 864e5) return { error: "Plan at most a year ahead." };
    if (kind === "window") {
      const clash = await db.query<{ note: string }>(
        "select note from calendar where project = $1 and kind = 'freeze' and starts < $3 and ends > $2 limit 1",
        [me.project, starts, ends],
      );
      if (clash.rows[0]) return { error: `That falls in a freeze: ${clash.rows[0].note}.` };
    }
    const { rowCount } = await db.query(
      `insert into calendar (org, project, kind, starts, ends, note) select $1,$2,$3,$4,$5,$6
       where (select count(*) from calendar where project = $2) < 200`,
      [me.org, me.project, kind, starts, ends, note.data],
    );
    if (!rowCount) return { error: "The calendar is full. Remove something first." };
    await db.query("select note($1)", [`planned a ${kind}: ${note.data}`]);
    return { show: "Added" };
  });

export const unplan = async (_: Said, form: FormData) =>
  change(form, {}, async (db, me) => {
    const id = z.uuid().safeParse(form.get("entry"));
    if (!id.success) return { error: "That entry doesn’t exist." };
    const { rows } = await db.query<{ kind: string; note: string }>(
      "delete from calendar where id = $1 and project = $2 returning kind, note",
      [id.data, me.project],
    );
    if (rows[0]) await db.query("select note($1)", [`removed a ${rows[0].kind} from the calendar: ${rows[0].note}`]);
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
