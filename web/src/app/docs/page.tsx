import type { Metadata } from "next";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export const metadata: Metadata = {
  title: "Docs",
  description: "Rehearse an encryption change on your own machine, block bad ones in GitHub, and run a safe live test.",
};

const COMMANDS = [
  ["record", "Read clients from nginx or HAProxy logs, or from Wireshark captures."],
  ["listen", "A test address for TLS and SSH. Point a program at it to see what it offers."],
  ["run -- npm test", "Record what your own program offers when it calls others."],
  ["watch", "Note each new kind of client as it connects, on Linux. It decrypts nothing."],
  ["rehearse", "Compare two versions of a config and see who breaks or weakens."],
  ["unused", "List the settings that none of your clients needs."],
  ["check", "The same, for every config a pull request changes."],
  ["notice", "Write a message for the owner of each client a change would affect."],
  ["strictest", "Search for the tightest settings that lose nobody."],
  ["ring", "Give each client one live try on new settings, through HAProxy."],
  ["connect", "Link this machine to a dashboard, so --send can share results."],
  ["audit", "Gather the evidence for a yearly encryption review."],
  ["inventory", "Write a CycloneDX list of the encryption in use."],
  ["verify", "Check that a signed record has not been changed."],
  ["mcp", "Let an AI coding agent rehearse a change before it makes one."],
];

export default function Page() {
  return (
    <>
      <Header here="docs" />
      <main id="content" className="page">
        <h1>Rehearse a change in five minutes</h1>
        <p>
          Curvefew is one program for your terminal. It works on macOS, Linux and Windows. Nothing leaves your machine
          unless you connect it to a dashboard. You can also try it in the <a href="/demo">demo</a> first.
        </p>
        <p>
          Download it from the <a href="https://github.com/AyushCoder9/curvefew/releases/latest">latest release</a>, or
          build it with Go 1.27:
        </p>
        <pre>go install github.com/AyushCoder9/curvefew/cmd/curvefew@latest</pre>

        <h2>1. Compare two files</h2>
        <p>
          Give it today’s settings and tomorrow’s. It knows nginx, HAProxy, Envoy, Caddy and OpenSSH, and it reads the
          files they include. With Docker running, it also starts the real server in a locked container and asks it.
        </p>
        <pre>{"curvefew rehearse nginx.conf nginx.new.conf"}</pre>
        <p>
          It tells you who would be locked out, who would connect with weaker protection, why, and the smallest fix. It
          ends with exit code 1 if anyone is.
        </p>
        <p>
          For AWS load balancers, give it Terraform or CloudFormation files that name an ELBSecurityPolicy. AWS runs
          those servers, so the answer is a prediction from AWS’s published list.
        </p>

        <h2>2. Use your own clients</h2>
        <p>
          Without a recording, it uses about 100 built-in programs. To use the ones that really connect to you, print a
          log line, paste it into your server, and read the log later.
        </p>
        <pre>
          {
            "curvefew log-line nginx\ncurvefew record /var/log/nginx/curvefew.log -o clients.json\ncurvefew rehearse --clients clients.json nginx.conf nginx.new.conf"
          }
        </pre>
        <p>
          The line needs nginx 1.31.2 or HAProxy 3.2, or newer. On older servers, use a packet capture:{" "}
          <code>curvefew record capture.pcap</code>.
        </p>

        <h2>3. Block bad changes in GitHub</h2>
        <p>
          Run <code>curvefew init</code>, set the path to your config, and add this step to a workflow that runs on pull
          requests.
        </p>
        <pre>{`permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v7
    with: { fetch-depth: 0 }
  - uses: AyushCoder9/curvefew@v1
    with: { comment: true }`}</pre>
        <p>
          If you accept a problem, say so in the file, with a reason and an end date. After that date it blocks again.
        </p>
        <pre>{`exceptions:
  - client: Java 8
    allow: locked-out
    until: 2027-03-01
    why: The warehouse scanner is replaced in February`}</pre>

        <h2>4. Try it live, safely</h2>
        <p>
          A rehearsal only covers clients you have seen. For the rest, open a curfew window. HAProxy gives each client
          one try on the new settings and sends it back to the old ones if that fails.
        </p>
        <pre>{`curvefew ring plan --listen :443 --old 10.0.0.5:8443 --new 10.0.0.5:9443 --new-config nginx.new.conf
curvefew ring start --for 10m
curvefew ring stop`}</pre>
        <p>
          Partners can also test themselves. Add <code>--test-door :9444</code> to the plan, and that address always has
          the new settings without touching live traffic.
        </p>
        <p>
          Clients that the rehearsal says will fail are never tried, and neither are clients that don’t work today. Add
          freeze days to curvefew.yml for sales and month ends, and no window opens on them. The window closes when
          failures become too common, when you stop it, or within 12 seconds if Curvefew itself dies. A client that
          can’t retry by itself loses that one request, so keep windows short and tell your partners. If you run several
          load balancers, a client may be tried once on each.
        </p>

        <h2>5. Share it with your team</h2>
        <p>
          The <a href="/dashboard">dashboard</a> is optional. Get a code in its settings, connect, then add{" "}
          <code>--send</code> to what you want to share. Without <code>--send</code>, nothing is sent.
        </p>
        <pre>{`curvefew connect <code>
curvefew watch --send
curvefew rehearse --send nginx.conf nginx.new.conf
curvefew ring start --send --for 10m`}</pre>
        <p>
          A window started with <code>--send</code> has a stop button on the dashboard. To send results from GitHub,
          link the repository in settings, add <code>id-token: write</code> to the workflow’s permissions, and set{" "}
          <code>project</code> on the check. There is no secret to store. Programmers can read the{" "}
          <a href="/openapi.json">API description</a>.
        </p>

        <h2>6. Show it to an auditor</h2>
        <p>
          This gathers an inventory of the encryption in use, what your clients really receive, and your signed
          rehearsals into one signed file. It is made for reviews such as PCI DSS 12.3.3, and it marks the parts only a
          person can answer.
        </p>
        <pre>{`curvefew rehearse --sign records/march.json nginx.conf nginx.new.conf
curvefew audit nginx.conf --records records -o audit.zip`}</pre>

        <h2>Give it to your AI agent</h2>
        <p>
          Curvefew speaks MCP (Model Context Protocol), so an agent can rehearse a change before it edits your settings.
          The tools can read but not change anything.
        </p>
        <pre>{`{ "mcpServers": { "curvefew": { "command": "curvefew", "args": ["mcp"] } } }`}</pre>

        <h2>Every command</h2>
        <dl className="cmds">
          {COMMANDS.map(([name, about]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{about}</dd>
            </div>
          ))}
        </dl>

        <h2>What it can’t do</h2>
        <ul>
          <li>It can’t rehearse a client nobody has seen. That is what the live window is for.</li>
          <li>Logs hold less than captures, so a few details of a client are assumed. Captures and watch are exact.</li>
          <li>It checks connections. It doesn’t check whether a client accepts your certificate’s issuer.</li>
          <li>For SSH it covers sshd_config, but not the live window. Mail and databases are not covered.</li>
        </ul>
      </main>
      <Footer />
    </>
  );
}
