import { redirect } from "next/navigation";
import { SignIn } from "@/dashboard/SignIn";
import { asPerson } from "@/server/db";
import { token } from "@/server/session";

export const dynamic = "force-dynamic";

export default async function Page() {
  const t = await token();
  const project = t ? await asPerson(t, null, async (_, me) => me.project).catch(() => null) : null;
  if (project) redirect(`/dashboard/${project}`);
  return (
    <main id="content" className="page">
      <SignIn />
    </main>
  );
}
