export const dynamic = "force-dynamic";

/** Tells visitors the public fingerprint of their own browser. Nothing is stored. */
export function GET(request: Request) {
  const ja4 = request.headers.get("x-vercel-ja4-digest") ?? "";
  return Response.json(
    { ja4: /^[a-z0-9]{10}_[a-f0-9]{12}_[a-f0-9]{12}$/.test(ja4) ? ja4 : null },
    { headers: { "Cache-Control": "no-store" } },
  );
}
