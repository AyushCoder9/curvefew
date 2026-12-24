# Threats

What someone could try, what stops it, and what is left. "Tested" names the check that would fail if it stopped working.

## On your machine

| Someone could | What stops it | Tested | What is left |
|---|---|---|---|
| Send a broken opening message to crash the reader | Go is memory safe, every length is checked, sizes are limited | `FuzzParse`, `FuzzFile`, `FuzzPacket`, `FuzzReader` | A slow input that is still under the limits |
| Flood the recording with made-up clients | 20,000 kinds at most, then only a counter. 65,536 open connections at most in the watcher | `TestLimit` | Real new clients are missed while the flood lasts |
| Hide a problem or block a change with fake clients | Only clients that finish connecting and send data count | `TestKnownOutcomes` | An attacker who really completes connections is a real client as far as anyone can tell |
| Put code in a config file | Only encryption settings are read, and a new file is written from them. The server runs without privileges on a read-only disk | `TestRenderedConfigBehavesTheSame` | A flaw in Docker or the server itself |
| Crash or stall it with a strange config file | Limits on size, nesting and includes | `FuzzConfig` | A slow input that is still under the limits |
| Make it read files outside the repository through an include line | Included files are opened inside the config's own folder only, and links that lead out are refused | `TestIncludeStaysInside` | Nothing known |
| Pass a Docker option as an image name in `curvefew.yml` | Names must match a strict pattern | `TestImageNames` | A real but hostile image. It runs in the same locked box, but Docker does download it |
| Give orders to an AI agent through a client or site name | Names are cut to 60 plain characters, and links are broken. They never affect the verdict | The MCP tests, and the demo's "Attack it" | The words themselves can still be read. Agents should treat results as data |
| Edit `curvefew.yml` in the same pull request to let a problem through | The comment points out that the rules changed. Exceptions need a reason and a date | By hand | The reviewer has to read it. Protect the file with code owners |

## The watcher

| Someone could | What stops it | What is left |
|---|---|---|
| Use the watcher to get into the machine | It opens one socket, then gives up root and all capabilities on every thread, and can't gain new ones | It can still read packets on the watched ports |
| Learn who your users are from the recording | No address, site name, key or random value is kept. Partner labels are scrambled with a key that stays on the machine | How many clients of each kind you have |

## The live gate

| Someone could | What stops it | What is left |
|---|---|---|
| Turn the test into an outage | One try for each client. A stop rule. Predicted failures are never tried. A window that isn't renewed closes in 12 seconds | A client that doesn't retry loses one request |
| Stop your window by failing on purpose | Nothing. Closing is the safe direction | You may have to run it again |
| Keep it open by sending many successes | Each client counts once, and needs a working connection first | Many real addresses could water down the failure rate. `--max-failures` sets a hard limit |

## The dashboard

| Someone could | What stops it | Tested |
|---|---|---|
| Read another company's rows through a bug in the site | Row security in Postgres. The site's account owns nothing and can't bypass it. A company is chosen by a function that checks the session, for one transaction | Every table, in `server.test.ts` |
| Steal a password | There are none. Passkeys only work on the real address | Whole-journey test |
| Slip someone into a GitHub sign-in they didn't start | The answer must come back to the browser that asked, with its one-time number and PKCE secret | `server.test.ts` |
| Use a hijacked GitHub account | It can look, but connecting machines, inviting and deleting need a passkey | `server.test.ts` |
| Add their own passkey with a stolen session | An existing passkey is asked for first. Without one, GitHub sign-in must be under five minutes old | `server.test.ts` |
| Use a stolen session | It lasts 12 hours. Connecting machines, inviting, changing projects and deleting ask for the passkey again | Whole-journey test |
| Replay or change a machine's request | Two signatures over the address, method and body. One-time numbers. Five-minute limit | `server.test.ts` |
| Send results as someone else's repository | GitHub's identity token must name the repository that the project's owner linked | `server.test.ts` |
| Start a live window from a hijacked dashboard | There is no way to. The dashboard can only stop one | By design |
| Change the history | Each line includes the hash of the one before | `server.test.ts` |

What is left: whoever controls the hosting account or the database owner can read and change everything, including the history. That is why signed records can be checked without the site.

## Building and releasing

GitHub Actions are pinned by commit. The website's packages are locked, and install scripts are off in CI. Go code is scanned for known flaws on every change. Releases carry checksums, an ingredient list (SBOM) and build provenance, which `gh attestation verify` checks. The weekly lab runs other people's programs, so the job that does has no write access, and what it hands over may only touch data files.
