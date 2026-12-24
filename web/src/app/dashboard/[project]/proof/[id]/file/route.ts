import { asPerson } from "@/server/db";
import { token } from "@/server/session";

export const dynamic = "force-dynamic";

export async function GET(_: Request, { params }: { params: Promise<{ project: string; id: string }> }) {
  const { project, id } = await params;
  const uuid = /^[0-9a-f-]{36}$/;
  if (!uuid.test(project) || !uuid.test(id)) return new Response(null, { status: 404 });
  const record = await asPerson(await token(), project, async (db) => {
    const { rows } = await db.query<{ record: object }>("select record from proof where project = $1 and id = $2", [
      project,
      id,
    ]);
    return rows[0]?.record ?? null;
  });
  if (!record) return new Response(null, { status: 404 });
  return new Response(`${JSON.stringify(record, null, 1)}\n`, {
    headers: {
      "Content-Type": "application/json",
      "Content-Disposition": `attachment; filename="curvefew-${id.slice(0, 8)}.json"`,
      "Cache-Control": "no-store",
    },
  });
}
