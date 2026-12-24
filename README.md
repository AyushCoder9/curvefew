<div align="center">

# Curvefew

**Retire old encryption without locking anyone out.**

[Live demo](https://curvefew.vercel.app/demo) · [Website](https://curvefew.vercel.app) · [Docs](https://curvefew.vercel.app/docs) · [Atlas](https://curvefew.vercel.app/atlas) · [Sample dashboard](https://curvefew.vercel.app/dashboard/sample)

[![CI](https://github.com/AyushCoder9/curvefew/actions/workflows/ci.yml/badge.svg)](https://github.com/AyushCoder9/curvefew/actions/workflows/ci.yml)
[![Real servers](https://github.com/AyushCoder9/curvefew/actions/workflows/real.yml/badge.svg)](https://github.com/AyushCoder9/curvefew/actions/workflows/real.yml)
[![Release](https://img.shields.io/github/v/release/AyushCoder9/curvefew?color=0f7a68)](https://github.com/AyushCoder9/curvefew/releases/latest)
[![License](https://img.shields.io/badge/license-Apache%202.0-0f7a68)](LICENSE)

<a href="https://curvefew.vercel.app"><img src="docs/tour.webp" alt="A tour: a harbour town where houses go dark when a rule locks their program out, a pull request that is blocked for deleting one word, and a live test that stops itself" width="860"></a>

</div>

## The problem

Every program that connects to your server can only use the encryption it knows. Turn off an old version, cipher or key exchange, and some of them stop working. You find out from the complaints.

The opposite mistake is worse, because nobody complains. Delete one word from a config, and every client still connects while losing its protection against future quantum computers. The file is valid and the tests pass.

Curvefew remembers what your clients can do and replays them against **your real server software with tomorrow's settings**. Before anything changes, you see who breaks, who quietly gets weaker, why, and the smallest fix.

```console
$ curvefew rehearse nginx.conf nginx.new.conf

shop.test  (nginx, 102 clients)
5 programs would be locked out.
  locked out  Erlang 21       It does not speak any TLS version the server allows.
                              Smallest fix: allow TLS 1.2
  locked out  Node 8          It does not speak any TLS version the server allows.
                              Smallest fix: allow TLS 1.2
  ...
```

## Try it

In your browser, with nothing to install: **[curvefew.vercel.app/demo](https://curvefew.vercel.app/demo)**. The same engine runs inside the tab, and nothing you type leaves it.

On your machine, take a program from the [latest release](https://github.com/AyushCoder9/curvefew/releases/latest), or build it with Go 1.27:

```sh
go install github.com/AyushCoder9/curvefew/cmd/curvefew@latest
curvefew rehearse old.conf new.conf
```

With Docker running, it asks the real server in a locked container. Without Docker, add `--rules-only` for a prediction.

## What it does

| | |
|---|---|
| **Rehearse** | nginx, HAProxy, Envoy, Caddy and OpenSSH configs, including the files they include. AWS load balancer policies as predictions |
| **Catch quiet losses** | A change that weakens clients is blocked too, even when everyone still connects |
| **Know your clients** | From one log line, a Wireshark capture, or a Linux watcher that decrypts nothing. Or start with 149 recorded programs |
| **Guard pull requests** | A GitHub check that comments with the result. Exceptions need a reason and an end date |
| **Tighten** | Finds the strictest settings that lose nobody, and the settings nobody needs |
| **Test live** | Gives each client one try on the new settings through HAProxy, sends it back if that fails, and closes itself when failures are more common than normal |
| **Tell partners** | Writes a message for each affected client's owner, and can open an address where they test themselves |
| **Prove it** | Records signed with Ed25519 and post-quantum ML-DSA-65, a CycloneDX inventory, and an audit pack for reviews such as PCI DSS 12.3.3 |
| **Help AI agents** | An MCP server, so a coding agent can check a change before making it |
| **Share** | An optional dashboard with passkeys, signed machines and a remote stop button |

## Block bad changes in GitHub

Run `curvefew init`, point it at your config, and add this to a workflow that runs on pull requests:

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v7
    with: { fetch-depth: 0 }
  - uses: AyushCoder9/curvefew@v1
    with: { comment: true }
```

## How well it works

Each number comes from a test in this repository, and the misses are published.

| Check | Result |
|---|---|
| Predictions against real nginx, HAProxy, Envoy, Caddy and OpenSSH, with random settings and clients | **0 wrong in 388,800** |
| Predictions against 103 real program versions over TLS, seven rules | 719 of 721 |
| Predictions against 47 real SSH programs, six rules, down to the exact key exchange | 288 of 288 |
| The six silent post-quantum losses from [*Nothing Breaks*](https://arxiv.org/abs/2609.07849) | All caught |
| Live test with 24 clients that each open many connections at once | No client failed twice, in 20 runs |

Details, limits and how to repeat them: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## How it works

```mermaid
flowchart LR
  subgraph yours["Your network"]
    L["Server log, capture<br/>or watcher"] --> R["Recording<br/>what clients can do"]
    C["Old and new config"] --> E
    R --> E["Fast rules"]
    R --> B["Your real server<br/>in a locked container"]
    C --> B
    E --> V["Verdicts, reasons, fixes"]
    B --> V
    V --> G["Live gate<br/>HAProxy"]
  end
  V -. "only with --send" .-> D["Dashboard"]
```

A program's first message lists what it can do, and it isn't encrypted. Curvefew keeps that list and drops the address, site name, keys and random values. To rehearse, it builds a fresh message with the same abilities and sends it to a real server that runs your new settings with throwaway certificates. The fast rules predict the same answer in about a microsecond, so searching thousands of settings takes no time. Every week the two are compared with new random input.

More in [docs/DESIGN.md](docs/DESIGN.md).

## Safety

- **Nothing leaves your network** unless you add `--send`. There are no analytics.
- **Private keys are never needed.** The test server gets throwaway certificates of the same type.
- **Your config never runs as it is.** Only its encryption settings are copied into a new file, for a container without privileges or a writable disk.
- **The gate fails safe.** If Curvefew dies during a live test, HAProxy goes back to the old settings within 12 seconds.

What was considered, and what is left: [docs/THREATS.md](docs/THREATS.md). To report a problem, see [SECURITY.md](SECURITY.md).

## What it can't do

- Rehearse a client nobody has seen. The live test is for those.
- See whether a client trusts your certificate's issuer, or has pinned your old certificate.
- Test SSH live, or cover mail servers and databases.

## Develop

```sh
make test      # needs only Go
make real      # compares with real servers, needs Docker
make engine    # builds the browser engine

cd web && pnpm install && pnpm dev
```

| Folder | |
|---|---|
| `cmd/curvefew` | The command line |
| `internal/hello`, `ssh`, `rules`, `verdict` | Read a client's first message, predict the server's answer, judge the difference |
| `internal/nginx`, `haproxy`, `envoy`, `caddy`, `aws` | Read each kind of config |
| `internal/box`, `live`, `rehearse` | Run real servers safely and ask them |
| `internal/capture`, `watch`, `ring` | Packets, the watcher, the live gate |
| `wasm`, `web` | The browser engine, and the site with its demo and dashboard |
| `lab` | Runs real program versions and records what they do |

## Credits

Traffic study: [CESNET-TLS-Year22](https://zenodo.org/records/10608607), CC BY 4.0. Fonts: [Piazzolla](https://github.com/huertatipografica/piazzolla) and [Commissioner](https://github.com/kosbarts/Commissioner), OFL.

Made by [Ayush Kumar Singh](https://github.com/AyushCoder9). Licensed under [Apache 2.0](LICENSE).
