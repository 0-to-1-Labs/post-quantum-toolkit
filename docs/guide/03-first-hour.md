# 3. The first hour

Three steps. Each one ends with a check.

## Step 1: Check your domains (10 minutes)

Make a list of your public domains. Then:

```
pqtk-check example.com
```

Read the line "Key exchange":

| You see | Meaning |
|---|---|
| A name with `MLKEM` in it, `GOOD` | Recorded traffic stays protected for modern visitors. |
| A name with no `MLKEM` in it | The key exchange is classical. Go to step 2. |
| `UNKNOWN` | The checker got no result. Check the domain name and the port. |

A file of domains gives a summary table. Keep the output; it is your starting point.

**Check:** you have one result for each domain.

## Step 2: Turn on hybrid key exchange where it is a setting (30 minutes)

A hybrid key exchange combines a classical algorithm and a post-quantum algorithm. The post-quantum part is the protection.
The common one for the web is `X25519MLKEM768`.
Source: [RFC 10024](https://www.rfc-editor.org/info/rfc10024/), read 2026-12-02.

**If you run your own server:**

```
pqtk-config detect
```

The command reads your server version and prints the next command. That command prints the lines for your config file.
If your software is too old, the tool says so and names the version that you need. It does not print a config that cannot work.

The lines use the default profile, `pq-required`. The server then refuses each client that has no hybrid key exchange.
If you must serve such clients, see [page 4](04-first-month.md), step 2.

**If you cannot change the server,** put a [proxy image](../proxy-images.md) in front of it. Your application does not change.

**If a provider ends TLS for you,** see [page 8](08-cloud.md).

**Check:**

```
pqtk-probe check your-host:443 --profile pq-required
```

`PASS` means: a modern client got a hybrid key exchange, in a real connection, and the server refused a classical one. A config file that looks right is not a check.

## Step 3: Update SSH (20 minutes)

SSH is how administrators log in to servers. A recorded SSH session holds commands and passwords.

- OpenSSH 9.9 added the hybrid key exchange `mlkem768x25519-sha256`.
  Source: [OpenSSH release notes](https://www.openssh.org/releasenotes.html), read 2026-12-02.
- A server with OpenSSH 8.8 offers no hybrid key exchange.
  Source: [`specs/00-context.md`](../../specs/00-context.md) section 4.5, tested 2026-12-03.

So the first fix is an update of OpenSSH, on the servers and on your own computer. Both ends matter.

**Check:**

```
pqtk-probe ssh your-host:22
```

`predicted_kex_class: hybrid` is the result that you want. For a fleet, see [SSH hardening](../ssh.md).

## What you have after one hour

- A list of your domains with a result for each.
- A hybrid key exchange on the servers that you control.
- A list of what you could not change: old software, providers, vendors. That list is the input for [the first month](04-first-month.md).

You have **not** fixed your certificate, your old traffic, or your old secrets. See [page 5](05-cannot-fix-yet.md) and [page 9](09-rotate.md).

Next: [4. The first month](04-first-month.md)
