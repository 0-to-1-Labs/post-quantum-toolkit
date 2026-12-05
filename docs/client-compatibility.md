# Client compatibility

The default profile, `pq-required`, refuses each client that offers no hybrid group. You must know which of your clients those are.
Browsers negotiate a hybrid group. The risk is in everything else: Java services, Python scripts, old `curl`, mobile SDKs, monitoring agents, and partner integrations.

The client compatibility harness tests real clients against the proxy images and publishes the result as a matrix.

## How a test works

```mermaid
sequenceDiagram
    participant H as Harness
    participant C as Client container
    participant S as Proxy image
    H->>S: Start under a profile
    H->>C: Start at a pinned version
    C->>S: One HTTPS request with default settings
    S-->>H: Access log line with the negotiated group
    H->>C: Repeat with the PQ setting of the client, if it has one
    H->>C: Repeat against pq-required
    C-->>H: The error text, if the handshake fails
```

The server log is the source of truth. The client's own report is a cross-check only.
The harness finds the log line of each request by a unique request path.

## The clients

| Family | Clients |
|---|---|
| Browsers | Chrome, Firefox, Edge. Safari through a macOS runner. |
| Command line | `curl` (per TLS library), `wget`, OpenSSL `s_client` |
| Python | `ssl`, requests, httpx, aiohttp, across Python 3.9 to 3.14 |
| Java | JDK 11, 17, 21, 25 `HttpClient`; Netty; OkHttp |
| Go | `net/http`, from Go 1.22 |
| Rust | reqwest with rustls and with native-tls |
| Node.js | 18, 20, 22, 24 |
| .NET | 6, 8, 10 on Linux |
| Others | PHP curl, Ruby `net/http`, PostgreSQL `libpq`, gRPC clients |

Each client version is pinned by image digest.

## The matrix

Each row has:

- The client, its version, and its TLS library and version.
- The group that it negotiates by default.
- The group that it negotiates when configured, and the setting that you need.
- The result against `pq-required`, with the exact error text.
- The test date and the tool version.

The result is a JSON file per run, a Markdown table, and a static HTML page in `docs/`.

<!-- TODO: link the rendered matrix here when the first run exists. -->

## The middlebox test

A hybrid handshake has a larger first message. It can exceed one packet, and some old network devices drop it.
The harness puts a network stage between the client and the server that simulates three failure modes:

1. A ClientHello that is split across TCP segments.
2. A small MTU.
3. A proxy that reads only the first packet.

The test records whether the handshake completes.

## Test your own things

- **Your own endpoint.** The harness can target your endpoint in place of a proxy image.
- **Your own client.** The harness can test your client container against the reference servers.

A new client needs one directory with three files: a Dockerfile, a script that makes one request, and a `client.toml` with the versions.

<!-- TODO: add the harness commands when the CLI is final. -->

## Limits

- A row is true for the tested version and date. Read both.
- Mobile clients (iOS, Android) need real devices.
- The harness tests clients. The [support matrix](support-matrix.html) covers servers.
- The harness makes no connection outside its Docker network, except when you target your own endpoint.
