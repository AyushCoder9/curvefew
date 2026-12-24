
const pw = require(process.env.PLAYWRIGHT), [kind, exe, channel, recorder, ...ports] = process.argv.slice(2);
(async () => {
  const b = await pw[kind].launch({ executablePath: exe || undefined, channel: channel || undefined });
  console.log("VERSION " + b.version());
  const open = async (port) => {
    const c = await b.newContext({ ignoreHTTPSErrors: true }), p = await c.newPage();
    let ok = false;
    try { ok = (await p.goto(`https://localhost:${port}/`, { timeout: 8000 })).status() === 200; } catch {}
    await c.close();
    return ok;
  };
  await open(recorder);
  for (const p of ports) console.log("R " + p + " " + ((await open(p)) ? "OK" : "NO"));
  await b.close();
})();
