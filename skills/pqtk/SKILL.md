---
name: pqtk
description: Check, configure, and prove post-quantum (PQ) cryptography with the Post Quantum Toolkit (PQTK). Use this whenever the user asks whether a site, server, API, SSH host, or cluster is "post-quantum", "PQ", "quantum-safe", or "quantum-ready"; mentions ML-KEM, X25519MLKEM768, hybrid key exchange, "harvest now, decrypt later", CNSA 2.0, or the NSA post-quantum advisory; wants TLS settings for nginx, HAProxy, Apache httpd, Caddy, Traefik, or Envoy that turn on PQ key exchange; wants to put a PQ TLS proxy in front of a service; wants to know which clients still use classical key exchange; or wants to rotate secrets after a move to PQ. Also use it to read the output of pqtk-probe, pqtk-check, pqtk-config, or pqtk-monitor, even when the user does not name the toolkit.
license: Apache-2.0
compatibility: Needs a shell. Works best with the PQTK tools installed (pqtk-probe, pqtk-config) or Docker. Falls back to openssl 3.5 or later.
---

# Post Quantum Toolkit (PQTK)

PQTK is a set of open source tools that turn on post-quantum key exchange and prove the result.
This skill tells you how to use those tools for a user, and how to report what you find without a false promise.

## The one idea

**A config that looks right is not proof. Only a real handshake is proof.**

A server can list a hybrid group and still give a classical connection. A load balancer in front of it can end TLS with other settings.
So every answer about "is this PQ" comes from a handshake that a tool made, and you quote the **negotiated group** from it.
If you could not make a handshake, say that you do not know. Do not infer the answer from a config file, a version number, or a vendor page.

Two words to keep apart:

- **supports**: the server has the group in its list.
- **negotiates**: a real connection selected it. Only this one counts.

## Step 1: Find the tools

Check what is available before you plan. Do not assume a tool exists, and do not guess a flag: run `--help` first when you have not seen it in this session.

```bash
for t in pqtk-probe pqtk-check pqtk-config pqtk-monitor pqtk-gate pqtk-vpn; do
  command -v "$t" >/dev/null 2>&1 && echo "found: $t" || echo "missing: $t"
done
# A PQTK checkout, and a probe that is already built there
[ -f profiles.toml ] && [ -d crates/pqtk-probe ] && echo "found: PQTK checkout" && ls target/release/pqtk-probe target/debug/pqtk-probe 2>/dev/null
# Running PQTK proxy containers, with their published ports
command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}} {{.Image}} {{.Ports}}' 2>/dev/null | grep -i pqtk
openssl version 2>/dev/null
```

Then use the first route that works:

| Route | When | How |
|---|---|---|
| The installed tool | It is on `PATH`. | Run it. |
| A PQTK checkout | The current directory, or a path the user gives, has `profiles.toml` and `crates/pqtk-probe`. | Use a binary that is already in `target/release/` or `target/debug/`. If there is none and `cargo` exists, `cargo build --release -p pqtk-probe`. Do not install a toolchain for this; take the next route. For the generator: `uv run pqtk-config`. |
| A PQTK proxy container | Docker is available and a PQTK proxy container is running. | `docker exec <container> pqtk-probe ...`. The image holds the probe and OpenSSL 3.5. Read the note on targets below. |
| `openssl` 3.5 or later | No PQTK tool is available. | See "The openssl fallback" in [reference/commands.md](reference/commands.md). Say in your answer that this is a weaker check. |
| Nothing | No tool, and `openssl` is older than 3.5. | Tell the user what to install. Do not answer the PQ question from memory. |

An `openssl` older than 3.5 (and LibreSSL, which macOS ships) cannot offer a hybrid group. A classical result from such a client says nothing about the server.

**Where the probe runs decides what it proves.** Inside a container, the address the user gave (for example `localhost:18443`, a published host port) does not exist; the probe gets "connection refused" and exit code 2.
There, probe the container's own listener: `127.0.0.1:<PQTK_LISTEN>`, default `127.0.0.1:8443`. When several containers run, match the user's port in the `docker ps` port column to pick the right one.
A result from inside the container proves the local listener only. Say so in the report, and prefer a probe on the host for the address the user named.

When a PQTK probe and an `openssl` 3.5 or later are both present, one `openssl s_client` run is a cheap second opinion from another TLS library. Use it for a result that matters.

## Step 2: Pick the task

| The user wants | Do this | Detail |
|---|---|---|
| "Is this endpoint PQ?" | `pqtk-probe check <host:port> --profile pq-required --json` | [reference/commands.md](reference/commands.md) |
| A plain-words verdict for a domain | `pqtk-check <domain>` if present; otherwise the probe, and write the verdict yourself | [reference/results.md](reference/results.md) |
| TLS settings for a server they run | `pqtk-config detect`, then `pqtk-config generate ...` | [reference/commands.md](reference/commands.md) |
| PQ TLS in front of a service, no code change | A proxy image with Compose | [reference/commands.md](reference/commands.md) |
| "Is my SSH server PQ?" | `pqtk-probe ssh <host:22> --json` | [reference/results.md](reference/results.md) |
| To know which clients are still classical | `pqtk-monitor report`, or count `tls_group` in the access log | [reference/commands.md](reference/commands.md) |
| To move to `pq-required` | Measure first, switch second, prove third | "Profiles" below |
| To read a tool result or a log line | Read [reference/results.md](reference/results.md) first | |
| To know what is not fixed | Read [reference/limits.md](reference/limits.md) | |

Read a reference file when you reach its task. They are short.

## Profiles

Every PQTK tool uses the same three named policies.

| Profile | What the server accepts | Use |
|---|---|---|
| `pq-required` | Hybrid groups only. TLS 1.3 only. A classical client gets a TLS alert. | The default of every tool. It refuses old clients. |
| `compat` | Hybrid groups first, then a classical fallback (`secp384r1`). TLS 1.2 and 1.3. | An explicit choice of the user, for old clients. The fallback connections are not protected. |
| `cnsa` | `MLKEM1024` first, then `SecP384r1MLKEM1024`. TLS 1.3 and AES-256-GCM only. | A best effort toward CNSA 2.0. nginx, HAProxy, and Apache httpd only. |

The default profile of every tool is `pq-required`. `pqtk-probe check` has no default: you name the profile, and `pq-required` is the routine choice.
`compat` is an explicit choice of the user, for old clients that cannot offer a hybrid group. Do not select it for the user.
Under `compat`, tell the user that the fallback connections and every TLS 1.2 connection have no protection against an attack on classical key exchange.
`pq-required` refuses old clients. Say so before the user loads it on a live server.
When the user must keep old clients, the order is: run `compat` as a stated choice, measure the classical share, upgrade those clients, then switch, then prove it with `pqtk-probe check --profile pq-required`.

## Whose endpoint is it

A probe makes ordinary TLS or SSH connections, the same as a browser. It is safe to run against a host the user names.
Keep it to that: probe the hosts the user asks about, and do not expand to address ranges, neighbor hosts, or other ports on your own.
If the user asks you to check many hosts they do not own, ask what the purpose is before you start.

## Changing a live server

Generating a config is safe. Loading it is a change to a production system.

- Show the fragment and where it goes. Let the user load it, or ask before you do.
- Run the server's own config check before a reload (`nginx -t`, `haproxy -c`, `apachectl configtest`, `caddy validate`).
- After the reload, run `pqtk-probe check`. The change is done only when the check passes.
- Never set `PQTK_SELFTEST=off` to make a container start. A failed self-test is the tool doing its job: read the reason.

## How to report

Lead with the answer, then the evidence, then the limits. Use this shape:

```
**Result:** <one sentence: what a modern client negotiates with this endpoint>

**Evidence:**
- Command: `<the exact command>`
- Negotiated group: `<name>` (<hybrid | pq | classical>), TLS <version>, cipher `<suite>`
- Server prefers hybrid: <true | false | not tested>
- Classical clients: <accepted with `<group>` | refused with a TLS alert | not tested>
- AES-128: <refused | accepted | not tested>
- Certificate: <key algorithm>, signature <algorithm>, strength <pq | classical | weak>
- Findings: <each `findings` sentence from the tool, or none>
- Not tested: <the `not_tested` groups>

**What this does not cover:** <the limits that apply to this result>

**Next step:** <one action, with the command that verifies it>
```

Write "not tested" on a line that you did not test. Never fill a line from an assumption.
The "Not tested" line matters: the probe cannot offer every group, and the user must know what a pass leaves open.

Under `pq-required` and `cnsa`, `check` makes the classical-only handshake, and a failure sentence names the group when the server accepts it.
Under `compat`, `check` makes no classical-only handshake, because the profile permits classical clients. To fill the "Classical clients" line there, also run `pqtk-probe tls <host:port> --mode classical-only`.
For an SSH result, report `predicted_kex` with its class, and the host key classes (`host_key_classes`, `host_key_pq_offered`).

**One endpoint is not the organization.** When the user asks about "we" or "our company" and you probed one endpoint, answer for that endpoint and say that the rest is not tested.
When the user needs a sentence for a manager, give one they can repeat as it is, for example:
"New connections from modern clients to this service use a hybrid post-quantum key exchange. Old clients still connect without it, and those connections are not protected. The certificate is classical, and it is the weakest part of the connection. Data sent before the change is not protected."

## Words to use and to avoid

The user will repeat your words to their manager or their auditor, so a loose word becomes false assurance.

- Do not say a system is "quantum safe", "quantum proof", or "quantum secure". Say what is protected: "new connections from modern clients use a hybrid key exchange".
- Do not say "compliant" with CNSA 2.0, FIPS 140-3, or another standard. PQTK makes no compliance claim, and neither does a pass under the `cnsa` profile.
- A classical certificate on a public site is expected, not a failure: no public CA issues PQ certificates, and no setting changes that. Say also that the certificate is the weakest part of the connection. Invent no mitigation.
- A `weak` certificate is a finding with an action: a certificate with a current key size and hash (P-384 or RSA 3072, with SHA-384). That gives the strength `classical`. It is a compatibility choice. Do not call it safe, and do not present it as a safe state for a limited time.
- Do not call a classical key, certificate, or group safe because it is large. A larger key does not stop an attacker who can attack the algorithm.
- A classical connection "has no protection against an attack on classical key exchange", or is "not protected". Do not tie the risk to a future event or to a kind of computer. Do not say "protected until ...". The date of a practical attack is unknown.
- A hybrid group is safe because of its PQ part only.
- PQ key exchange protects confidentiality of new sessions. Say plainly that it does not protect the certificate, traffic that was already recorded, or secrets that crossed a classical connection before.
- No public document names a broken algorithm. If the user asks whether something is "broken", say what the NSA advisory and the joint statement say, and label inference as inference. Do not repeat a social media claim as fact.

## When something fails

| You see | Meaning | Do |
|---|---|---|
| Exit code 1 | Policy failure. The endpoint does not match the profile. | Quote the `failure:` sentences. They name the cause. |
| Exit code 2 | The probe could not prove the result: no connection, a timeout, no TLS alert. | Report "no result", not "fail" and not "pass". Check host, port, firewall. |
| Exit code 64 | Usage error. | Run `--help` and correct the command. |
| `server_prefers_hybrid: false` | The server lists a hybrid group and selects a classical one for some clients. | On OpenSSL-based servers the group list needs `/` between tiers. Generate the fragment with `pqtk-config`. |
| `tls_group` is classical in a log | That client did not offer a hybrid group. This occurs only under `compat`. The connection is not protected. | Look at the client, not the server. |
| A proxy image exits at startup | Fail closed: the self-test could not prove the profile, or the image cannot apply a setting. | Read stderr. Do not turn the self-test off. |
| `pqtk-config` refuses | The TLS library has no hybrid group (OpenSSL before 3.5.0, Go before 1.24). | Tell the user the version it names. Offer a proxy image as the other route. |

## More in the toolkit

A PQTK checkout has user docs in `docs/`: start with `docs/README.md`. The plain-language guide for non-experts is in `docs/guide/`.
Point the user there for depth; quote from it when the user wants a source.
