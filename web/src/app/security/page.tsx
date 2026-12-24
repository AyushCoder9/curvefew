import type { Metadata } from "next";
import self from "@/data/self.json";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export const metadata: Metadata = {
  title: "Security",
  description: "What Curvefew protects, how it was tested, and how to report a problem.",
};

export default function Page() {
  return (
    <>
      <Header />
      <main id="content" className="page">
        <h1>How Curvefew protects you, and itself</h1>
        <p>It reads your server settings and your traffic, so it has to be safer than the things it checks.</p>

        <h2>Your settings and keys</h2>
        <ul>
          <li>Your private keys are never opened. The test server gets throwaway certificates of the same type.</li>
          <li>
            Your config is not run as it is. Curvefew writes a new one with only the encryption settings, so nothing
            else in your file can act.
          </li>
          <li>
            The real server runs in a container with a read-only disk, no privileges, an ordinary user, and ports open
            only to your own machine.
          </li>
        </ul>

        <h2>Your traffic</h2>
        <ul>
          <li>The watcher reads the opening message, which is not encrypted, and the sizes of what follows.</li>
          <li>
            It keeps no address, site name, key or content. The kernel drops everything else before Curvefew sees it.
          </li>
          <li>After opening the network socket it gives up root and every special permission, for good.</li>
        </ul>

        <h2>Hostile input</h2>
        <ul>
          <li>Every size is limited, and floods of made-up clients can’t fill your disk.</li>
          <li>
            Names from logs are cut down to plain characters before a person or an AI agent reads them, and they never
            affect the result. <a href="/demo#attack">Try to break it</a>.
          </li>
          <li>A pull request that edits Curvefew’s own rules is pointed out to the reviewer.</li>
        </ul>

        <h2>The dashboard</h2>
        <ul>
          <li>You sign in with a passkey or GitHub. There is no password to steal and no email to leak.</li>
          <li>
            Risky changes, such as connecting a machine or deleting data, always ask for a passkey. Signing in with
            GitHub isn’t enough for those.
          </li>
          <li>We ask GitHub for no permissions, and give its access token back as soon as we know who you are.</li>
          <li>
            Every machine signs each request with Ed25519 and ML-DSA-65. A copied request can’t be used twice, and old
            ones are refused.
          </li>
          <li>
            The database itself separates companies. The website’s own account can’t switch that off, and automated
            tests try to read another company’s rows on every change.
          </li>
          <li>Live windows can be stopped from the dashboard but never started from it.</li>
        </ul>

        <h2>Signed records</h2>
        <p>
          Records carry two signatures, Ed25519 and the post-quantum ML-DSA-65. Both must hold. A signature proves a
          record hasn’t changed since it was signed. It doesn’t prove that the person who signed it ran an honest test.
        </p>

        <h2>How it was tested</h2>
        <ul>
          <li>
            Its predictions were compared with real nginx, HAProxy, Envoy, Caddy and OpenSSH servers in 388,800 random
            connections. The current rules made no mistakes in them.
          </li>
          <li>
            They were also compared with 104 real programs under seven rules. They matched 726 of 728 times. In both
            misses, GnuTLS refused a post-quantum certificate that it says it supports. For 47 SSH programs under six
            rules, all 288 matched, including the exact key exchange.
          </li>
          <li>
            It catches all six cases from the paper <a href="https://arxiv.org/abs/2609.07849">Nothing Breaks</a>, four
            for TLS and two for SSH. In each, a valid change removes post-quantum protection and nothing reports it.
          </li>
          <li>In 20 live-gate test runs with many connections at once, no client failed twice.</li>
          <li>Nobody outside the project has reviewed the code yet.</li>
        </ul>

        <h2>This site, checked by its own tool</h2>
        <p>
          Every week each recorded program’s opening message is sent to this site. On {self.date}, {self.in} of{" "}
          {self.asked} got in.
          {self.refused.length > 0 &&
            ` ${self.refused.join(", ")} didn’t, because it knows nothing our web host accepts.`}{" "}
          Of the {self.able} that can use post-quantum keys, {self.quantum === self.able ? "all" : self.quantum}{" "}
          received them.
        </p>

        <h2>Report a problem</h2>
        <p>
          Please use a{" "}
          <a href="https://github.com/AyushCoder9/curvefew/security/advisories/new">private report on GitHub</a>. You’ll
          get a reply within a week. Please don’t test against other people’s servers.
        </p>
      </main>
      <Footer />
    </>
  );
}
