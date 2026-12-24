#!/usr/bin/env python3
"""The same test as run.py, for browsers. They run on this machine, because their encryption depends on it.

    PLAYWRIGHT=/path/to/node_modules/playwright-core python3 lab/browsers.py
"""
import datetime as dt
import json
import re
import subprocess
import sys

import run

JS = """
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
"""


def main():
    server = run.start_server()
    name = "curvefew-lab-front"
    run.sh("docker", "rm", "-f", name)
    # The lab server is only reachable inside its own network, so put a plain forwarder in front of it.
    ports = list(run.PORTS.values())
    forward = "; ".join(f"socat TCP-LISTEN:{p},fork,reuseaddr TCP:{run.SERVER}:{p} &" for p in ports).replace("&;", "&")
    r = run.sh("docker", "run", "-d", "--name", name, "--network", run.NET, *[a for p in ports for a in ("-p", f"127.0.0.1:{p}:{p}")],
               "--entrypoint", "sh", "alpine/socat", "-c", forward + " wait", timeout=120)
    if r.returncode:
        sys.exit(r.stderr)
    script = run.HERE / "src" / "browser.cjs"
    script.write_text(JS)
    try:
        for label, kind, exe, channel, library in json.loads(sys.stdin.read()):
            rec = run.Recorder()
            r = subprocess.run(["node", script, kind, exe, channel, str(rec.port), *map(str, ports)], capture_output=True, text=True, timeout=200)
            got = {int(m[1]): m[2] == "OK" for m in re.finditer(r"^R (\d+) (OK|NO)", r.stdout, re.M)}
            v = re.search(r"^VERSION (\d+(?:\.\d+)?)", r.stdout, re.M)
            if not rec.raw or len(got) != len(ports) or not v:
                print(label, "no data", (r.stderr or r.stdout)[-300:])
                continue
            full = f"{label} {v[1] if label == 'Safari' else v[1].split('.')[0]}"
            out = {"name": full, "library": library, "image": "", "date": dt.date.today().isoformat(), "server": server, "raw": rec.raw,
                   "real": {rule: got[p] for rule, p in run.PORTS.items()}}
            (run.OUT / (re.sub(r"[^a-z0-9.]+", "-", full.lower()) + ".json")).write_text(json.dumps(out, indent=1) + "\n")
            print(f"{full:14}", "".join("Y" if got[p] else "." for p in ports))
    finally:
        run.sh("docker", "rm", "-f", name, run.SERVER)
        run.sh("docker", "network", "rm", run.NET)


main()
