import { timingSafeEqual } from "node:crypto";
import { sha, tx } from "@/server/db";

export const dynamic = "force-dynamic";

/** Runs once a day: removes what has expired. */
export async function GET(request: Request) {
  const want = process.env.CRON_SECRET;
  if (!want || !timingSafeEqual(sha(request.headers.get("authorization") ?? ""), sha(`Bearer ${want}`)))
    return new Response(null, { status: 404 });
  await tx((db) => db.query("select sweep()"));
  return Response.json({ ok: true });
}
