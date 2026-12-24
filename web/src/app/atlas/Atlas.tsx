"use client";
import { useId, useState } from "react";
import atlas from "@/data/atlas.json";
import overSSH from "@/data/ssh.json";
import { Scroll } from "@/ui/Scroll";

type Rule = keyof (typeof atlas)[number]["works"];
const RULES: { rule: Rule; short: string; long: string }[] = [
  { rule: "legacy", short: "Everything allowed", long: "every old version and cipher is allowed" },
  { rule: "modern-ciphers", short: "Modern ciphers", long: "only modern ciphers are allowed" },
  { rule: "no-p256", short: "No P-256", long: "P-256 key exchange is switched off" },
  { rule: "p384-certificate", short: "P-384 certificate", long: "the only certificate is P-384" },
  { rule: "tls13-only", short: "TLS 1.3 only", long: "only TLS 1.3 is allowed" },
  { rule: "post-quantum-only", short: "Post-quantum keys", long: "key exchange must be post-quantum" },
  { rule: "post-quantum-certificate", short: "Post-quantum certificate", long: "the only certificate is post-quantum" },
];
const families = [...new Set(atlas.map((a) => a.family))];

type SshRule = keyof (typeof overSSH)[number]["works"];
const SSH_RULES: { rule: SshRule; name: string }[] = [
  { rule: "defaults", name: "OpenSSH 10.3 as it comes" },
  { rule: "modern-ciphers", name: "Modern ciphers" },
  { rule: "ed25519-only", name: "Ed25519 host key" },
  { rule: "post-quantum-only", name: "Post-quantum keys" },
  { rule: "ml-kem-only", name: "ML-KEM only" },
];

/** The oldest version from which every newer one gets in, plus any older ones that also do. */
function since(family: string, rule: Rule) {
  const list = atlas.filter((a) => a.family === family); // newest first
  let first: string | null = null;
  for (const a of list) {
    if (!a.works[rule]) break;
    first = a.version;
  }
  const oldest = list.at(-1)?.version;
  if (first === oldest) return { text: "All", kind: "all" };
  const run = list.findIndex((a) => !a.works[rule]);
  const alone = list
    .slice(run)
    .filter((a) => a.works[rule])
    .map((a) => a.version)
    .reverse();
  if (!first && alone.length === 0) return { text: "None", kind: "none" };
  return { text: [...alone, ...(first ? [`${first} and up`] : [])].join(", "), kind: "some" };
}

export function Atlas() {
  const [family, setFamily] = useState("Java");
  const [rule, setRule] = useState<Rule>("post-quantum-only");
  const id = useId();
  const works = atlas.filter((a) => a.works[rule]).length;
  const chosen = RULES.find((r) => r.rule === rule);
  const list = atlas.filter((a) => a.family === family);
  const date = atlas[0]?.date ?? "";
  return (
    <main id="content" className="page atlas">
      <h1 aria-live="polite">
        {works} of {atlas.length} programs get in when {chosen?.long}
      </h1>
      <p>
        I ran each version for real and let it try to connect to a real nginx under seven rules. Pick a rule to see who
        copes.
      </p>
      <Scroll label="Which versions get in">
        <table>
          <caption>Which versions get in</caption>
          <thead>
            <tr>
              <th scope="col">Program</th>
              {RULES.map((r) => (
                <th scope="col" key={r.rule}>
                  <button type="button" aria-pressed={rule === r.rule} onClick={() => setRule(r.rule)}>
                    {r.short}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {families.map((f) => (
              <tr key={f}>
                <th scope="row">{f}</th>
                {RULES.map((r) => {
                  const s = since(f, r.rule);
                  return (
                    <td key={r.rule} data-kind={s.kind} data-on={rule === r.rule}>
                      {s.text}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </Scroll>
      <h2>Version by version</h2>
      <div className="pick">
        <label htmlFor={id}>Program</label>
        <select id={id} value={family} onChange={(e) => setFamily(e.target.value)}>
          {families.map((f) => (
            <option key={f}>{f}</option>
          ))}
        </select>
      </div>
      <Scroll label="Version by version">
        <table>
          <thead>
            <tr>
              <th scope="col">Version</th>
              <th scope="col">Encryption library</th>
              {RULES.map((r) => (
                <th scope="col" key={r.rule}>
                  {r.short}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {list.map((a) => (
              <tr key={a.name}>
                <th scope="row">{a.version}</th>
                <td>{a.library}</td>
                {RULES.map((r) => (
                  <td key={r.rule} data-kind={a.works[r.rule] ? "all" : "none"}>
                    {a.works[r.rule] ? "Gets in" : "Locked out"}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Scroll>
      <h2>SSH programs</h2>
      <p>
        {overSSH.filter((s) => s.pq).length} of {overSSH.length} get post-quantum protection from a new OpenSSH server.
        Some know only NTRU Prime and others only ML-KEM, so a server needs both to protect everyone who can be.
      </p>
      <Scroll label="SSH programs">
        <table>
          <thead>
            <tr>
              <th scope="col">Program</th>
              <th scope="col">Key exchange it gets</th>
              {SSH_RULES.map((r) => (
                <th scope="col" key={r.rule}>
                  {r.name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {overSSH.map((a) => (
              <tr key={a.name}>
                <th scope="row">{a.name}</th>
                <td>
                  {a.kex.replace(/-sha\d+$/, "")}
                  {a.pq && " (post-quantum)"}
                </td>
                {SSH_RULES.map((r) => (
                  <td key={r.rule} data-kind={a.works[r.rule] ? "all" : "none"}>
                    {a.works[r.rule] ? "Gets in" : "Locked out"}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Scroll>
      <h2>How to read this</h2>
      <p>
        Tested on {date} with official container images and default settings. Your own program can differ if someone
        changed its settings or its encryption library. The library matters more than the version number: the same
        Python on a newer system can behave differently.
      </p>
      <p>
        Chrome and Firefox ran on a Mac. Safari was tested through WebKit on macOS 27, which uses the same system
        encryption. These results only say who connects. Someone can connect and still lose protection, which is what a{" "}
        <a href="/demo#quiet-loss">rehearsal</a> looks for.
      </p>
    </main>
  );
}
