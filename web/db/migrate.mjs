// Applies schema.sql. DATABASE_OWNER_URL is the owner. APP_PASSWORD, needed only the first time, becomes the
// website's own password.
import { readFileSync } from "node:fs";
import pg from "pg";

const { DATABASE_OWNER_URL: url, APP_PASSWORD: password } = process.env;
if (!url || (password && !/^[A-Za-z0-9_-]{24,}$/.test(password))) {
  console.error("Set DATABASE_OWNER_URL. APP_PASSWORD, if set, needs 24 or more letters and digits.");
  process.exit(1);
}
const db = new pg.Client({ connectionString: url });
await db.connect();
try {
  await db.query("begin");
  await db.query(readFileSync(new URL("schema.sql", import.meta.url), "utf8"));
  if (password) await db.query(`alter role curvefew_app password '${password}'`);
  await db.query("commit");
  process.stdout.write("The database is up to date.\n");
} finally {
  await db.end();
}
