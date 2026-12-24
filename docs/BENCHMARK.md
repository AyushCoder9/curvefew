# Benchmark

Run on one Mac on 24 December 2026, with nginx 1.31.11, HAProxy 3.3.20, Envoy 1.40.2 and Go 1.27.5. The misses are listed too.

## Fast rules against real servers

Each run makes random settings and random clients, asks the real server, and compares.

| Server | Connections | Wrong yes or no | Right, but wrong detail |
|---|---|---|---|
| nginx | 72,000 | 0 | 0 |
| nginx, through the cleaned file Curvefew writes | 72,000 | 0 | 0 |
| HAProxy | 72,000 | 0 | 0 |
| Envoy | 72,000 | 0 | 0 |

These are three runs of the current code. Earlier code was wrong at times. The last case was found on the same day: Chrome had started to send a list of trusted authorities, Curvefew rebuilt it as empty bytes, and Envoy refused about 1% of connections that it would have accepted from the real Chrome. Random settings can miss a rule that nobody thought to vary, so zero here isn't proof of zero everywhere.

Repeat it with `make real`.

## Fast rules against real programs

103 program versions, each really connecting to nginx under seven settings. 719 of 721 predictions were right.

| Miss | Why |
|---|---|
| GnuTLS from Alpine 3.20 and 3.23, with a post-quantum certificate | The program says it accepts that signature, then refuses the certificate. The server's side was right |

No result: curl 7.55.0 and 8.0.1 (no image), Go 1.12, Bun 1.0.36 and 1.1.45, OpenSSL on Alpine 3.9 (could not be recorded).

Repeat it with `python3 lab/run.py --again`, then `go run lab/tools/import.go`.

## Quiet losses

The four TLS cases from [*Nothing Breaks*](https://arxiv.org/abs/2609.07849), against 102 programs. Nobody is locked out in any of them, and nginx accepts every file.

| Change | Programs that lose post-quantum protection | Caught |
|---|---|---|
| Hybrid group removed | 32 | Yes |
| Hybrid moved down one place, with server order on | 30 | Yes |
| Pure ML-KEM instead of the hybrid | 32 | Yes |
| The default site on the port decides | 32 | Yes, on both sites |

I rebuilt two of these from the paper's description, because the part I read doesn't print the exact files. Its two SSH cases aren't covered.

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

## Not measured

Real phones, traffic from a real company, and more than one load balancer.
