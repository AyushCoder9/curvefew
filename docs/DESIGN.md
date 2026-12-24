# Design

How Curvefew works, and why it is built this way.

## The idea

A client's first message lists everything it can do: versions, ciphers, key exchange methods and signatures. The server picks from that list or refuses. So if you keep the lists, you can ask "what would happen to each of my clients?" for settings that don't exist yet.

Two answers matter. **Locked out** means the server refuses. **Weaker** means it still connects, but with less than it had: post-quantum protection, forward secrecy, a newer version, a better cipher or a stronger certificate key. A weaker client raises no error anywhere, so Curvefew treats it as a failure too.

## Shapes

A client is stored as its *shape*: its abilities, in order. Dropped on arrival are the address, the site name, every key and random value, session tickets, and any text the client chose freely. Unknown names become the word "other".

A shape can be turned back into a fresh first message that a real server answers the same way as the original. One shape stands for everyone who runs that program, and a year of traffic from a national network has only about 20,000 of them.

## Two engines

```mermaid
flowchart LR
  S["Shapes"] --> F["Fast rules"]
  S --> R["Real server in a container"]
  N["New settings"] --> F
  N --> R
  F --> C{"Same answer?"}
  R --> C
  C -->|yes| V["Verdict"]
  C -->|no| D["The real server wins,<br/>and the report says so"]
```

- **Fast rules** follow the decisions of OpenSSL (nginx, HAProxy), BoringSSL (Envoy), Go (Caddy) and OpenSSH. They run anywhere, including a browser tab, and make searches possible.
- **The real server** has the final word. It is the version you name, started from a file that holds only your encryption settings and throwaway certificates.

Each covers the other's weakness. Random comparison has found mistakes in the rules that reading the standards didn't, such as Go putting ChaCha20 first unless the client's first cipher is AES-GCM.

Every verdict says how it was reached: *predicted* by the rules, *rehearsed* on a real server, or *seen live* when that kind of client got through a real window on the same file.

## Reading configs like the server does

The surprises are in the details, so each reader follows its server:

- nginx takes `ssl_ecdh_curve` from the default site on a port, whatever the other sites say, and `nginx -t` doesn't mention it.
- OpenSSH uses the **first** value it finds. An included drop-in can therefore override a main file that nobody touched.
- OpenSSL 3 switches off TLS 1.0 and 1.1 unless the security level is 0, even when they are listed.

Included files are read only from inside the config's own folder. A pull request can't point Curvefew at anything else.

## Fixes and strictest settings

For a client that is locked out, the fixer repairs the reason the server gave, runs the rules again, and repeats up to four steps. Each candidate is tried and never assumed, because allowing an older version can also hurt.

The strictest settings come from trying combinations of version floor, cipher family and key exchange set, then dropping ciphers one at a time while nobody is worse off. It never removes post-quantum key exchange to look strict.

## The live gate

You can only rehearse clients you have seen. For the rest there is a short live window.

```mermaid
stateDiagram-v2
  [*] --> New
  New --> Ready: worked on the old settings
  Ready --> Tried: first connection in a window
  Tried --> Passed: it worked
  Tried --> Old: it failed, so the next one goes back
  New --> Old: predicted to fail, never tried
```

HAProxy reads the first message and passes everything on untouched. A small Lua filter judges from the size and order of messages whether each handshake worked, so nothing is decrypted.

- **One try, even with many connections at once.** Counting and reading are a single step inside HAProxy.
- **A lease.** The window stays open only while Curvefew renews it, every four seconds. If Curvefew dies, it closes within 12.
- **A stop rule you can check all the time.** Each failure makes a bet against "all is well" grow, and each success shrinks it. At 1,000 to 1 the window closes. [Safe testing](https://arxiv.org/abs/1906.07801) keeps false alarms below 1 in 1,000, however often you look.

Clients behind one address that look the same share a try. If you run several load balancers, each keeps its own list.

## The watcher

It opens one Linux packet socket with a filter inside the kernel, then gives up root and every special permission for good. The filter drops downloads before they reach the program. It reads TLS over TCP, HTTP/3 and SSH, puts split messages back together, and works out from message sizes whether each connection succeeded.

## Unknown clients

How long should you watch before you switch? The usual formula (Good–Turing) was too low 88% of the time on a real year of traffic, so Curvefew doesn't show one comforting number. The dashboard looks back at each past day and shows how much of the traffic after it was new, and it points out times you haven't watched, such as a quarter end.

## Signed records

A record is an [in-toto](https://in-toto.io) statement in a DSSE envelope, naming the settings by SHA-256. It carries two signatures, Ed25519 and ML-DSA-65, and both must hold, so it survives if either method is broken one day. Anyone can check it offline.

## The dashboard

It is optional and only receives what you `--send`.

- **Postgres separates companies.** The website's account owns nothing and can't bypass row security. A company is chosen by a function that checks the session, for one transaction. Without that, every table looks empty.
- **People** sign in with a passkey or GitHub. Risky changes always need a passkey used in the last five minutes.
- **Machines** sign each request twice ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)), and each request works once.
- **GitHub checks** use GitHub's short-lived identity token, so there is no secret to store.
- **It can stop a live window, never start one.**
- **Counts** are kept per day and deleted after 13 months. The history is a hash chain.

The site never runs your settings and never connects to an address you type in. Rehearsals happen on your machine or in your CI.

## The browser demo

The Go engine is compiled to WebAssembly and runs in a worker. "Ask a real server" starts Go's own TLS server inside the tab and handshakes with it in memory. The town on the home page is drawn with a small WebGL 2 renderer written for it, and the bell's outline is the elliptic curve y² = x³ − 3x + 24.

## Choices

| Choice | Why |
|---|---|
| Go | One file to install, a full TLS stack and ML-DSA in the standard library, and the same code runs in a browser |
| One Go dependency, a YAML parser | Less to trust |
| HAProxy for the gate | It already reads what is needed without decrypting, and people know how to run it |
| Plain SQL and CSS | Fewer layers between the code and what it does |
| Exceptions in a file, not the dashboard | They get reviewed like any other change |

## Not planned

Decrypting traffic, replacing your load balancer, scanning other people's servers, or issuing certificates.
