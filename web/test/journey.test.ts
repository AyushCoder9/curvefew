// A person's whole path through the site, in a real browser with a virtual passkey, plus every demo station.
// Needs the site running with a database, and CURVEFEW pointing at the program.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { type Browser, chromium, type Page } from "playwright-core";

const SITE = process.env.SITE_URL ?? "http://localhost:4310";
const BIN = process.env.CURVEFEW ?? "curvefew";
const home = mkdtempSync(join(tmpdir(), "curvefew-"));
const cli = (...args: string[]) => {
  try {
    return execFileSync(BIN, args, {
      cwd: home,
      env: { ...process.env, HOME: home, XDG_CONFIG_HOME: home },
      encoding: "utf8",
      stdio: "pipe",
    });
  } catch (e) {
    const x = e as { stdout: string; stderr: string };
    return `${x.stdout}${x.stderr}`;
  }
};
let browser: Browser;
before(async () => {
  browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
});
after(() => browser.close());

const troubles: string[] = [];
async function visitor() {
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => troubles.push(e.message));
  page.on("console", (m) => m.type() === "error" && !m.text().includes("status of 4") && troubles.push(m.text()));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const signs = async () =>
    (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials[0]?.signCount ?? 0;
  return { page, signs };
}
const click = (p: Page, name: string | RegExp) => p.getByRole("button", { name }).click();
const heading = (p: Page) => p.locator("h1").innerText();
const project = /dashboard\/[0-9a-f-]{36}$/;
async function joinTeam(p: Page, name: string) {
  await p.getByLabel("Your name").fill(name);
  await click(p, "Create a passkey");
  const code = await p.locator(".codebox").innerText();
  await p.getByRole("link", { name: /saved it/ }).click();
  await p.waitForURL(project);
  return code;
}

test("join, connect a machine, share, invite, recover and leave", async () => {
  const { page: a, signs } = await visitor();
  await a.goto(`${SITE}/dashboard`);
  const recovery = await joinTeam(a, "Asha");
  const base = a.url();

  await click(a, "Get a connection code");
  const code = (await a.locator("output.codebox").innerText()).split(" ").at(-1) ?? "";
  assert.match(cli("connect", code, "--site", SITE, "--name", "edge-1"), /Connected to/);
  copyFileSync(new URL("../public/sample.log", import.meta.url), join(home, "a.log"));
  assert.match(cli("record", "--send", "a.log"), /Sent \d+ kinds of client/);
  const config = (v: string) =>
    `events {} http { server { listen 443 ssl; server_name a.test; ssl_certificate p256.pem; ssl_protocols ${v}; } }`;
  writeFileSync(join(home, "old.conf"), config("TLSv1.2 TLSv1.3"));
  writeFileSync(join(home, "new.conf"), config("TLSv1.3"));
  assert.match(cli("rehearse", "--rules-only", "--send", "--cert", "p256.pem=p256", "old.conf", "new.conf"), /Sent to/);
  await a.goto(base);
  assert.match(await heading(a), /kinds of client/);
  await a.goto(`${base}/proof`);
  const [file] = await Promise.all([a.waitForEvent("download"), a.getByRole("link", { name: /Download/ }).click()]);
  await file.saveAs(join(home, "record.json"));
  assert.match(cli("verify", "record.json", "--settings", "new.conf"), /Both signatures hold/);

  await a.goto(`${base}/curfews`);
  const soon = new Date(Date.now() + 3 * 864e5).toISOString().slice(0, 10);
  const freeze = a.locator("form", { hasText: "Add a freeze" });
  await freeze.getByLabel("First day").fill(soon);
  await freeze.getByLabel("Why").fill("Big sale");
  await click(a, "Add a freeze");
  await a.locator(".lines b", { hasText: "Big sale" }).waitFor();
  const planned = a.locator("form", { hasText: "Plan a window" });
  await planned.getByLabel("Day").fill(soon);
  await planned.getByLabel("Start time").fill("10:00");
  await planned.getByLabel("What it tests").fill("TLS 1.3 only");
  await click(a, "Plan a window");
  await a.getByText("That falls in a freeze: Big sale.").waitFor();
  await click(a, "Remove");
  await a.locator(".lines b", { hasText: "Big sale" }).waitFor({ state: "detached" });

  await a.goto(`${base}/settings`);
  await click(a, "Make an invitation link");
  const link = await a.locator("output.codebox").innerText();
  const { page: b } = await visitor();
  await b.goto(link);
  await b.getByRole("heading", { name: "Join your team" }).waitFor();
  assert.equal(new URL(b.url()).hash, "", "the invitation leaves the address bar");
  await joinTeam(b, "Bela");
  assert.equal(b.url(), base, "they land in the same project");
  await b.goto(`${base}/settings`);
  assert.equal(await b.getByRole("button", { name: "Delete everything" }).count(), 0);

  const { page: lost } = await visitor();
  await lost.goto(`${SITE}/dashboard`);
  await click(lost, "I lost my passkey");
  await lost.getByLabel("Recovery code").fill(recovery);
  await click(lost, "Use the code");
  assert.notEqual(await lost.locator(".codebox").innerText(), recovery);
  await a.goto(base);
  assert.equal(a.url(), `${SITE}/dashboard`, "recovering signs the old session out");

  await click(a, "Sign in with a passkey");
  await a.waitForURL(project);
  await a.goto(`${base}/settings`);
  const n = await signs();
  // Pretend the sign-in was long ago. The site must ask for the passkey again before deleting anything.
  if (process.env.DATABASE_OWNER_URL) {
    const { default: pg } = await import("pg");
    const db = new pg.Client({ connectionString: process.env.DATABASE_OWNER_URL });
    await db.connect();
    await db.query("update auth.session set confirmed = now() - interval '1 hour'");
    await db.end();
  }
  await click(a, "Delete everything");
  await a.waitForURL(`${SITE}/dashboard`);
  if (process.env.DATABASE_OWNER_URL) assert.ok((await signs()) > n, "the passkey was used again");
  assert.match(cli("record", "--send", "a.log"), /not connected/);
  await b.goto(base);
  assert.equal(b.url(), `${SITE}/dashboard`, "everyone in the team is signed out");
});

test("every demo station works", async () => {
  const { page: p } = await visitor();
  const at = (s: string) => p.goto(`${SITE}/demo#${s}`);
  await at("rehearse");
  await click(p, "Ask a real server");
  await p.getByText("52 of 52 answers match.").waitFor({ timeout: 60_000 });
  await p.getByLabel("SSH (OpenSSH)").check();
  await p.getByRole("heading", { name: /quietly lose post-quantum/ }).waitFor();
  await click(p, "Ed25519 host key only");
  await p.getByRole("heading", { name: /would be locked out/ }).waitFor();
  await at("quiet-loss");
  await p.locator(".pull pre button").click();
  await p.getByRole("button", { name: "Merge blocked" }).waitFor();
  await at("strict");
  await p.locator(".kept").waitFor();
  await at("you");
  await p.locator(".doors li").first().waitFor();
  await at("fill");
  await click(p, "Use the sample log");
  await p.locator(".bars li").first().waitFor();
  await p
    .locator("input[type=file]")
    .setInputFiles(new URL("../../internal/capture/testdata/tcp.pcap", import.meta.url).pathname);
  await p.getByText("from tcp.pcap").waitFor();
  await at("missing");
  await p.locator(".chart").waitFor();
  await at("ring");
  await click(p, "Ring the bell");
  await p.locator(".verdict").waitFor({ timeout: 60_000 });
  assert.match(await heading(p), /stopped itself/);
  await at("prove");
  await click(p, "Sign it");
  await p.getByText("Both signatures hold.").waitFor();
  const record = p.locator("textarea");
  await record.fill((await record.inputValue()).replace("nginx.conf", "nginx.comf"));
  await p.getByText("Both signatures fail.").waitFor();
  await at("attack");
  assert.doesNotMatch(await p.locator(".comment").innerText(), /[<>@]|:\/\//);
  assert.deepEqual(troubles, []);
});
