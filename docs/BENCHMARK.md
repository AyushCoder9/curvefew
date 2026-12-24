# Benchmark

Run on one Mac on 24 December 2026, with nginx 1.31.11, HAProxy 3.3.20, Envoy 1.40.2, Caddy 2.11.9, OpenSSH 10.3 and Go 1.27.5. The misses are listed too.

## Fast rules against real servers

Each run makes random settings and random clients, asks the real server, and compares.

| Server | Connections | Wrong yes or no | Right, but wrong detail |
|---|---|---|---|
| nginx | 72,000 | 0 | 0 |
| nginx, through the cleaned file Curvefew writes | 72,000 | 0 | 0 |
| HAProxy | 72,000 | 0 | 0 |
| Envoy | 72,000 | 0 | 0 |
| Caddy | 72,000 | 0 | 0 |
| OpenSSH | 28,800 | 0 | 0 |

These are three runs of the current code. Earlier code was wrong at times, and these runs are how it was found. Two cases from the same day: the first Caddy run had the right verdicts but the wrong cipher in 528 of 24,000, because Go puts ChaCha20 first unless the client's first cipher is AES-GCM. And Chrome had started to send a list of trusted authorities, Curvefew rebuilt it as empty bytes, and Envoy refused about 1% of connections that it would have accepted from the real Chrome. Random settings can miss a rule that nobody thought to vary, so zero here isn't proof of zero everywhere.

AWS load balancer policies are predicted from AWS's published lists and were never compared with a real load balancer.

Repeat it with `make real`.

## Fast rules against real programs

104 program versions, each really connecting to nginx under seven settings. 726 of 728 predictions were right.

| Miss | Why |
|---|---|
| GnuTLS from Alpine 3.20 and 3.23, with a post-quantum certificate | The program says it accepts that signature, then refuses the certificate. The server's side was right |

No result: curl 7.55.0 and 8.0.1 (no image), Bun 1.0.36 and 1.1.45, OpenSSL on Alpine 3.9 (could not be recorded).

Repeat it with `python3 lab/run.py --again`, then `go run lab/tools/import.go`.

47 SSH programs, each really connecting to OpenSSH 10.3 under six settings. The server's log says what they agreed on. All 288 predictions were right, including the exact key exchange. (48 were run. PuTTY 0.81 came in two of the images and counts once.) No result: Paramiko 2.4.2, which fails with the library versions available today.

Repeat it with `python3 lab/ssh.py --again`. Both labs also run every week in GitHub Actions.

The whole lab was then run again from scratch on GitHub's servers, on x86 instead of ARM. Every program gave the same result as on the Mac. That run also recorded Go 1.12, which the Mac couldn't.

## Quiet losses

The four TLS cases from [*Nothing Breaks*](https://arxiv.org/abs/2609.07849), against 103 programs. Nobody is locked out in any of them, and nginx accepts every file.

| Change | Programs that lose post-quantum protection | Caught |
|---|---|---|
| Hybrid group removed | 32 | Yes |
| Hybrid moved down one place, with server order on | 30 | Yes |
| Pure ML-KEM instead of the hybrid | 32 | Yes |
| The default site on the port decides | 32 | Yes, on both sites |

I rebuilt two of these from the paper's description, because it doesn't print the exact files.

The SSH cases, against 47 programs:

| Change | Programs that lose post-quantum protection | Caught |
|---|---|---|
| Hybrids removed from `sshd_config` | 14 | Yes |
| The same, by a new drop-in file while `sshd_config` stays as it is | 14 | Yes |
| Only ML-KEM removed | 2 | Yes |
| Only NTRU Prime removed | 7 | Yes |

The last two are the paper's point that no single test client is enough: each change hurts programs that the other one doesn't.

## The live gate

| Check | Result |
|---|---|
| 24 clients, 12 of them old, 24 connections each in two bursts, 20 runs | Every old client failed once. No modern client failed. In a second window nobody failed |
| Everyone fails | Stopped after 2 failures |
| Curvefew is killed | HAProxy closes the window by itself. The lease is 12 seconds |
| Stop pressed on the dashboard | Closed 0.4 to 0.7 seconds later in three runs. It can take about four |
| False alarms, simulated | 1 in 4,000 healthy windows of 5,000 tries. The maths promises fewer than 1 in 1,000 |

## The watcher

Linux in Docker on the same Mac, one watcher, a real nginx.

| Load | Seen | Processor time |
|---|---|---|
| 30,000 new connections at 3,944 a second | 30,000 | 1.89 s of one core |
| 600 connections with 4 MB downloads each | 600 | 0.17 s of one core |

That is about 63 microseconds a connection. An earlier version kept downloads in the filter and missed 79 of those 600, so the filter now drops them in the kernel.

## Random damage

Everything that reads data from strangers is fuzzed for an hour a week in GitHub Actions: TLS and SSH opening messages, packets, capture files and config files. It has found two crashes so far, and both are now permanent tests:

- A Caddyfile that imports itself crashed the config reader. Found before the first release.
- One forged packet, with a sequence number exactly half way round, crashed the watcher and the capture reader. It took 14 minutes to find. Versions 1.0.0 and 1.0.1 have it, and 1.0.2 fixes it.

## Not measured

Real phones, traffic from a real company, and more than one load balancer.
