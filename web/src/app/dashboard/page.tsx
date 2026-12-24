import { redirect } from "next/navigation";
import { SignIn } from "@/dashboard/SignIn";
import { asPerson } from "@/server/db";
import { hasGithub } from "@/server/oauth";
import { token } from "@/server/session";

export const dynamic = "force-dynamic";

export default async function Page({ searchParams }: { searchParams: Promise<{ problem?: string | string[] }> }) {
  const { problem } = await searchParams;
  const t = await token();
  const project = t ? await asPerson(t, null, async (_, me) => me.project).catch(() => null) : null;
  if (project) redirect(`/dashboard/${project}`);
  return (
    <main id="content" className="page">
      <SignIn github={hasGithub()} problem={typeof problem === "string" ? problem : undefined} />
    </main>
  );
}
