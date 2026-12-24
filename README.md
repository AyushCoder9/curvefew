# Curvefew

Retire old encryption without locking anyone out.

**[Try it in your browser](https://curvefew.vercel.app/demo)** · [Home](https://curvefew.vercel.app) · [Atlas](https://curvefew.vercel.app/atlas) · [Docs](https://curvefew.vercel.app/docs) · [Sample dashboard](https://curvefew.vercel.app/dashboard/sample)

![A harbour town at dusk under a glowing bell](web/public/share.jpg)

Turning off an old version, cipher or curve can lock out programs you didn't know you had. A small edit can also remove post-quantum protection without any error at all. Curvefew remembers what your clients can do and replays them against your real server software with tomorrow's settings. You see who breaks, who gets weaker, why, and the smallest fix, before anything changes.

```console
$ curvefew rehearse nginx.conf nginx.new.conf

shop.test  (nginx, 102 clients)
5 programs would be locked out.
  locked out  Erlang 21                    It does not speak any TLS version the server allows.
                                           Smallest fix: allow TLS 1.2
  locked out  Node 8                       It does not speak any TLS version the server allows.
                                           Smallest fix: allow TLS 1.2
  ...
```

## What it does

| | |
|---|---|
| **Rehearse** | nginx, HAProxy and Envoy settings, with the real server running in a locked container |
| **Catch quiet losses** | Everyone still connects, but with weaker protection. This blocks the pull request too |
| **Record** | From one log line, a Wireshark capture, or a Linux watcher that decrypts nothing |
| **Ring** | A live window where each client gets one try through HAProxy, then goes back if it fails. It stops itself when failures are more common than normal |
| **Prove** | Records signed with Ed25519 and post-quantum ML-DSA-65 |
| **Ask** | An MCP server, so an AI coding agent can check a change before making it |

## Run it

You need Go 1.27, and Docker for the real servers.

```console
go build ./cmd/curvefew
./curvefew help
```

In GitHub Actions, see [`action.yml`](action.yml) and the [docs](https://curvefew.vercel.app/docs).

## How well it works

| Check | Result |
|---|---|
| Fast rules against real nginx, HAProxy and Envoy, random settings and clients | 0 wrong in 288,000 |
| Fast rules against 103 real program versions, seven settings | 719 of 721 |
| Live gate with 24 clients, each opening many connections at once | No client failed twice, in 20 runs |
| The four TLS cases from [*Nothing Breaks*](https://arxiv.org/abs/2609.07849) | All caught |

The misses, limits and how to repeat this are in [docs/BENCHMARK.md](docs/BENCHMARK.md). The threats considered are in [docs/THREATS.md](docs/THREATS.md).

## What it can't do

- Rehearse a client that nobody has seen. The live window is for those.
- See whether a client trusts your certificate's issuer, or has pinned your old certificate.
- Cover SSH, mail or databases yet.

## Layout

| Folder | |
|---|---|
| `cmd/curvefew` | The command line |
| `internal/hello`, `rules`, `verdict` | Read a client's first message, predict the server's answer, judge the difference |
| `internal/box` | Run real servers safely |
| `internal/ring`, `watch`, `capture` | The live gate, the watcher, packet reading |
| `wasm` | The same engine, for the browser |
| `web` | The site, demo and dashboard |
| `lab` | Runs real program versions and records what they do |

`make test` needs nothing but Go. `make real` compares with real servers. The dashboard's tests are `pnpm test:server` in `web`.

## Credits

Traffic study: [CESNET-TLS-Year22](https://zenodo.org/records/10608607), CC BY 4.0. Fonts: Piazzolla and Commissioner, OFL. Licence: [Apache 2.0](LICENSE).
