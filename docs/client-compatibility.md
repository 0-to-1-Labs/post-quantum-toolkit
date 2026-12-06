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

## What the matrix shows

Tested on 2026-12-06 against `pqtk-nginx`. The table is below; these are its main facts.

- **The TLS library decides, not the language version.** Python 3.9 on a Debian 13 image negotiates `X25519MLKEM768`. Python 3.13 on a Debian 12 image does not, because Debian 12 has OpenSSL 3.0. The same is true for requests, httpx, aiohttp, `curl`, PHP, Ruby, and .NET.
- **OpenSSL 3.0 has no hybrid group, and no setting adds one.** Each client on it fails under `pq-required`. Debian 12 and Ubuntu 22.04 and 24.04 have OpenSSL 3.0. You need OpenSSL 3.5.
- **Go needs two things:** Go 1.24 or later, and `go 1.24` or later in `go.mod`. A program built with Go 1.27 whose `go.mod` says `go 1.22` offers no hybrid group and fails under `pq-required`.
- **Java:** the provider of the JDK has `X25519MLKEM768` in JDK 25, not in JDK 11, 17, or 21. On the older JDKs, the Bouncy Castle provider gives a hybrid group. OkHttp follows the JDK. Netty with `netty-tcnative` has its own BoringSSL and negotiates `X25519MLKEM768` on JDK 21 also.
- **Node.js** 22.23 and 24.23 have a hybrid group (OpenSSL 3.5 inside). Node.js 18 and 20 have OpenSSL 3.0 and do not.
- **Rust:** reqwest 0.12 with `rustls-tls` uses the ring provider and fails under `pq-required`. reqwest 0.13, and reqwest with native-tls on OpenSSL 3.5, pass.
- **GNU Wget** (GnuTLS, Debian 12 and 13) has no hybrid group.
- **Browsers:** Chromium and Firefox negotiate `X25519MLKEM768`. WebKit on Linux does not; that build is not Safari.
- **`cnsa` is much harder than `pq-required`.** Its group is `SecP384r1MLKEM1024`. With default settings only Go 1.26 and later and Bouncy Castle offer it. `curl`, `openssl s_client`, Node.js, PHP, and JDK 25 need an explicit group list. Python has no setting for the group list.

A client that fails under `pq-required` gets a handshake failure alert from the server. The column with the error text shows what that client then prints, so you can find such a client in your own logs.

## The clients

Each client is a directory under `clients/`: a `Dockerfile`, a one-request program, and `client.toml`. Each version is a base image that is pinned by digest. To add a client, add a directory; `clients/README.md` has the rules.

| Family | Clients in the matrix |
|---|---|
| Browsers | Chromium, Firefox, and WebKit on Linux, with Playwright |
| Command line | `curl`, `openssl s_client`, GNU Wget, each on more than one Debian or Ubuntu release |
| Python | `urllib` on Python 3.9 to 3.14; requests, httpx, aiohttp |
| Java | `HttpClient` on JDK 11, 17, 21, 25; the same with Bouncy Castle; OkHttp; Netty with `netty-tcnative` |
| Go | `net/http` on Go 1.22 to 1.27, and the same program with an old `go.mod` |
| Rust | reqwest 0.12 with rustls and with native-tls; reqwest 0.13 with rustls |
| Node.js | 18, 20, 22, 24 |
| .NET | 8 and 10 on Linux |
| Others | PHP curl, Ruby `net/http` |

Not in the matrix, and why:

| Client | Reason |
|---|---|
| Chrome and Edge | The branded builds have no Linux arm64 package. They share the network code of Chromium. |
| Safari, iOS, Android | They need a device or a macOS runner. Not tested. |
| PostgreSQL `libpq` | Tested: the TLS handshake with `pqtk-nginx` in the tcp mode completes, and then `libpq` closes the connection, because the server names no ALPN protocol. The images have no ALPN setting. |
| gRPC clients | gRPC needs HTTP/2 over TLS. The http mode of `pqtk-nginx`, `pqtk-haproxy`, and `pqtk-envoy` offers HTTP/1.1 only, and `pqtk-caddy` logs no group. The TLS libraries of gRPC are in the matrix through other rows: Go `crypto/tls`, and Netty with BoringSSL. The BoringSSL inside `grpcio` is not. |
| .NET 6, Debian 11 | Out of support. Debian 11 can install no package in a build now. |

## The matrix

Each row is one client version. The three profile columns show the negotiated group of a request with default settings, from the server log.
The next columns show the result under `pq-required` with the PQ setting of the client turned on, and that setting.

Read the matrix file again with your own versions:

```
uv run pytest tests/e2e/test_compat_matrix.py                      # compare with compat-matrix.toml
PQTK_WRITE_COMPAT_MATRIX=1 uv run pytest tests/e2e/test_compat_matrix.py   # write it again
uv run python -m pqtk_harness.compat json                          # the JSON form
```

These commands test a guard set of eight client versions, one per TLS library. Set `PQTK_COMPAT_FULL=1` for each client version; the middlebox test needs that setting also.
The complete run takes about 8 minutes on one machine after the images exist. A weekly job runs it with the newest upstream images and opens an issue when a result changes.

The same table is in [client-matrix.html](client-matrix.html) and, for a program, in `compat-matrix.toml` at the top of the repository.

<!-- compat-matrix:start (made from compat-matrix.toml; do not edit) -->

| Family | Client | TLS library | `compat` | `pq-required` | `cnsa` | With the PQ setting, `pq-required` | The PQ setting | Error under `pq-required` | Tested |
|---|---|---|---|---|---|---|---|---|---|
| .NET | .NET HttpClient 10.0.15 | OpenSSL 3.0.13 30 Jan 2024 | `secp384r1` | **fails** | **fails** |  |  | HttpRequestException: error:0A000410:SSL routines::sslv3 alert handshake failure | 2026-12-06 |
| .NET | .NET HttpClient 8.0.34 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | HttpRequestException: error:0A000410:SSL routines::sslv3 alert handshake failure | 2026-12-06 |
| Browsers | Playwright chromium 159.0.8154.6 | the library of the browser | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Browsers | Playwright firefox 159.0 | the library of the browser | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Browsers | Playwright webkit 27.2 | the library of the browser | `secp384r1` | **fails** | **fails** |  |  | Page.goto: Peer sent fatal TLS alert: Handshake failed | 2026-12-06 |
| CLI | Wget 1.21.3 | ssl/gnutls | `secp384r1` | **fails** | **fails** |  |  | GnuTLS: A TLS fatal alert has been received. | 2026-12-06 |
| CLI | Wget 1.25.0 | ssl/gnutls | `secp384r1` | **fails** | **fails** |  |  | GnuTLS: A TLS fatal alert has been received. | 2026-12-06 |
| CLI | curl 7.88.1 | OpenSSL/3.0.22 | `secp384r1` | **fails** | **fails** | **fails** | `--curves X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. | OpenSSL/3.0.22: error:0A000410:SSL routines::sslv3 alert handshake failure | 2026-12-06 |
| CLI | curl 8.14.1 | OpenSSL/3.5.9 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | `--curves X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. |  | 2026-12-06 |
| CLI | curl 7.81.0 | OpenSSL/3.0.2 | `secp384r1` | **fails** | **fails** | **fails** | `--curves X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. | error:0A000410:SSL routines::sslv3 alert handshake failure | 2026-12-06 |
| CLI | openssl s_client 3.0.22 | OpenSSL 3.0.22 | `secp384r1` | **fails** | **fails** | **fails** | `-groups X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. | error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../ssl/record/rec_layer_s3.c:1602:SSL alert number 40 | 2026-12-06 |
| CLI | openssl s_client 3.5.10 | OpenSSL 3.5.10 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | `-groups X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. |  | 2026-12-06 |
| CLI | openssl s_client 3.0.2 | OpenSSL 3.0.2 | `secp384r1` | **fails** | **fails** | **fails** | `-groups X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. | error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../ssl/record/rec_layer_s3.c:1593:SSL alert number 40 | 2026-12-06 |
| Go | Go net/http go1.22.12 | crypto/tls go1.22.12 | `secp384r1` | **fails** | **fails** |  |  | remote error: tls: handshake failure | 2026-12-06 |
| Go | Go net/http go1.23.12 | crypto/tls go1.23.12 | `secp384r1` | **fails** | **fails** |  |  | remote error: tls: handshake failure | 2026-12-06 |
| Go | Go net/http go1.24.13 | crypto/tls go1.24.13 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Go | Go net/http go1.25.14 | crypto/tls go1.25.14 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Go | Go net/http go1.26.11 | crypto/tls go1.26.11 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Go | Go net/http go1.27.4 | crypto/tls go1.27.4 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Go | Go net/http go1.24.13, go.mod says go 1.22 | crypto/tls go1.24.13 | `secp384r1` | **fails** | **fails** | **fails** | Set `go 1.24` or later in go.mod. Or set `CurvePreferences` with `tls.X25519MLKEM768` first (tested), or `GODEBUG=tlsmlkem=1` (not tested). | remote error: tls: handshake failure | 2026-12-06 |
| Go | Go net/http go1.27.4, go.mod says go 1.22 | crypto/tls go1.27.4 | `secp384r1` | **fails** | **fails** | `X25519MLKEM768` | Set `go 1.24` or later in go.mod. Or set `CurvePreferences` with `tls.X25519MLKEM768` first (tested), or `GODEBUG=tlsmlkem=1` (not tested). | remote error: tls: handshake failure | 2026-12-06 |
| Java | Java HttpClient 11.0.33.1+1 | Bouncy Castle JSSE 1.87 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Java | Java HttpClient 17.0.21.1+2 | Bouncy Castle JSSE 1.87 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Java | Java HttpClient 21.0.13.1+2-LTS | Bouncy Castle JSSE 1.87 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Java | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87 | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Java | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87, signature schemes set | `X25519MLKEM768` | `X25519MLKEM768` | `SecP384r1MLKEM1024` |  |  |  | 2026-12-06 |
| Java | Java HttpClient 11.0.33.1+1 | JSSE (the JDK provider) | `secp384r1` | **fails** | **fails** | **fails** | The system property `jdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024`. | java.io.IOException: Received fatal alert: handshake_failure | 2026-12-06 |
| Java | Java HttpClient 17.0.21.1+2 | JSSE (the JDK provider) | `secp384r1` | **fails** | **fails** | **fails** | The system property `jdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024`. | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure | 2026-12-06 |
| Java | Java HttpClient 21.0.13.1+2-LTS | JSSE (the JDK provider) | `secp384r1` | **fails** | **fails** | **fails** | The system property `jdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024`. | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure | 2026-12-06 |
| Java | Java HttpClient 25.0.5.1+2-LTS | JSSE (the JDK provider) | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | The system property `jdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024`. |  | 2026-12-06 |
| Java | Java Netty 4.2.21.Final on JDK 21.0.13.1+2-LTS | BoringSSL | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Java | Java Netty 4.2.21.Final on JDK 25.0.5.1+2-LTS | BoringSSL | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Java | Java OkHttp 5.5.1 on JDK 21.0.13.1+2-LTS | JSSE (the JDK provider) | `secp384r1` | **fails** | **fails** |  |  | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure | 2026-12-06 |
| Java | Java OkHttp 5.5.1 on JDK 25.0.5.1+2-LTS | JSSE (the JDK provider) | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Node.js | Node.js https v18.20.8 | OpenSSL 3.0.16 | `secp384r1` | **fails** | **fails** | **fails** | The option `ecdhCurve: "X25519MLKEM768:SecP384r1MLKEM1024"`. It needs OpenSSL 3.5 in Node.js. | EPROTO write EPROTO error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../deps/openssl/openssl/ssl/record/rec_layer_s3.c:1605:SSL alert number 40 | 2026-12-06 |
| Node.js | Node.js https v20.20.2 | OpenSSL 3.0.19 | `secp384r1` | **fails** | **fails** | **fails** | The option `ecdhCurve: "X25519MLKEM768:SecP384r1MLKEM1024"`. It needs OpenSSL 3.5 in Node.js. | EPROTO write EPROTO error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../deps/openssl/openssl/ssl/record/rec_layer_s3.c:1601:SSL alert number 40 | 2026-12-06 |
| Node.js | Node.js https v22.23.5 | OpenSSL 3.5.9 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | The option `ecdhCurve: "X25519MLKEM768:SecP384r1MLKEM1024"`. It needs OpenSSL 3.5 in Node.js. |  | 2026-12-06 |
| Node.js | Node.js https v24.23.0 | OpenSSL 3.5.9 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | The option `ecdhCurve: "X25519MLKEM768:SecP384r1MLKEM1024"`. It needs OpenSSL 3.5 in Node.js. |  | 2026-12-06 |
| Others | PHP curl 8.2.36 (libcurl 8.14.1) | OpenSSL/3.5.9 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | `CURLOPT_SSL_EC_CURVES` with `X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. |  | 2026-12-06 |
| Others | PHP curl 8.4.28 (libcurl 8.14.1) | OpenSSL/3.5.9 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** | `X25519MLKEM768` | `CURLOPT_SSL_EC_CURVES` with `X25519MLKEM768:SecP384r1MLKEM1024`. It needs OpenSSL 3.5. |  | 2026-12-06 |
| Others | Ruby net/http 3.2.11 | OpenSSL 3.5.5 27 Jan 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Others | Ruby net/http 3.4.13 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python aiohttp 3.14.5 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | ClientConnectorSSLError(ConnectionKey(host='HOST', port=8443, is_ssl=True, ssl=<ssl.SSLContext object at 0xe44b158133d0>, proxy=None, proxy_auth=None, proxy_headers_hash=None, server_hostname=None), SSLError(1, '[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c | 2026-12-06 |
| Python | Python aiohttp 3.14.5 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python httpx 0.29.0 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | ConnectError('[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c:1011)') | 2026-12-06 |
| Python | Python httpx 0.29.0 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python requests 2.34.2 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | SSLError(MaxRetryError("HTTPSConnectionPool(host='HOST', port=8443): Max retries exceeded with url: /m-python-requests-feaacbb01f (Caused by SSLError(SSLError(1, '[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c:1011)')))")) | 2026-12-06 |
| Python | Python requests 2.34.2 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.10.22 | OpenSSL 3.5.7 9 Jun 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.11.18 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.12.16 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.12.16 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | URLError(SSLError(1, '[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c:1011)')) | 2026-12-06 |
| Python | Python urllib 3.13.18 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.13.18 | OpenSSL 3.0.22 25 Aug 2026 | `secp384r1` | **fails** | **fails** |  |  | URLError(SSLError(1, '[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c:1035)')) | 2026-12-06 |
| Python | Python urllib 3.14.10 | OpenSSL 3.5.9 29 Sep 2026 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Python | Python urllib 3.9.25 | OpenSSL 3.5.1 1 Jul 2025 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Rust | Rust reqwest 0.12.28 | native-tls (the OpenSSL of the base image) | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |
| Rust | Rust reqwest 0.12.28 | rustls (the default provider of reqwest) | `secp384r1` | **fails** | **fails** |  |  | received fatal alert: HandshakeFailure | 2026-12-06 |
| Rust | Rust reqwest 0.13.5 | rustls (the default provider of reqwest 0.13) | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |  |  |  | 2026-12-06 |

<!-- compat-matrix:end -->

## The middlebox test

A hybrid ClientHello is larger than one network packet. The key share of `X25519MLKEM768` alone has 1,216 bytes.
Tested: each client with a hybrid group sends a ClientHello of 1,449 to 1,882 bytes, and one TCP segment on an Ethernet path holds 1,448. A classical ClientHello has 277 to 517 bytes.

The harness puts a relay between the client and `pqtk-nginx` (profile `compat`). The relay acts like three kinds of network device:

| Mode | What the relay does | Result |
|---|---|---|
| Split | It sends the ClientHello to the server in pieces of 100 bytes. | Each client connects, with the same group as with no relay. |
| Small segments | Each side has a segment size of 536 bytes, as on a path with a small MTU. | The same. |
| Reads the first packet only | It resets the connection when the ClientHello is larger than one segment. Some old firewalls and load balancers act this way. | Each client with a large ClientHello fails. A client with a small one connects. |

So a server and a client handle a large ClientHello correctly. The risk is a device on the path that expects the ClientHello in one packet.
Such a device breaks a client that offers a hybrid group **before** the server can answer, so the `compat` profile does not help: the client never reaches the fallback.
Go 1.23 shows it: it negotiates the classical `secp384r1` in the end, but its first message has an older draft key share and 1,466 bytes, so the device resets it.

If clients fail only on one network path, test that path: `pqtk-compat endpoint` from a host behind it, or one client with its hybrid group off.

<!-- middlebox-matrix:start (made from middlebox-matrix.toml; do not edit) -->

| Client | TLS library | ClientHello, bytes | Split | Small segments | Reads the first packet only |
|---|---|---|---|---|---|
| Playwright chromium 159.0.8154.6 | the library of the browser | 1786 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Playwright firefox 159.0 | the library of the browser | 1882 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| curl 7.88.1 | OpenSSL/3.0.22 | 517 | `secp384r1` | `secp384r1` | `secp384r1` |
| curl 8.14.1 | OpenSSL/3.5.9 | 1564 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| .NET HttpClient 10.0.15 | OpenSSL 3.0.13 30 Jan 2024 | 277 | `secp384r1` | `secp384r1` | `secp384r1` |
| Go net/http go1.23.12 | crypto/tls go1.23.12 | 1466 | `secp384r1` | `secp384r1` | **fails** |
| Go net/http go1.27.4 | crypto/tls go1.27.4 | 1502 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Java HttpClient 25.0.5.1+2-LTS | JSSE (the JDK provider) | 1606 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Java HttpClient 21.0.13.1+2-LTS | Bouncy Castle JSSE 1.87 | 1577 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Java Netty 4.2.21.Final on JDK 25.0.5.1+2-LTS | BoringSSL | 1449 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Node.js https v24.23.0 | OpenSSL 3.5.9 | 1581 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Python urllib 3.14.10 | OpenSSL 3.5.9 29 Sep 2026 | 1520 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Rust reqwest 0.13.5 | rustls (the default provider of reqwest 0.13) | 1476 | `X25519MLKEM768` | `X25519MLKEM768` | **fails** |
| Wget 1.25.0 | ssl/gnutls | 517 | `secp384r1` | `secp384r1` | `secp384r1` |

<!-- middlebox-matrix:end -->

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

Both commands run from a copy of the repository, with Docker.

```
uv run pqtk-compat client-image my-registry/my-client:1.2
uv run pqtk-compat endpoint https://service.example.com --ca-file roots.pem --client curl-openssl --client go
```

`client-image` starts `pqtk-nginx` under each profile and runs your image against it. Your image must follow the rules of `clients/README.md`: it reads `PQTK_URL`, `PQTK_CA_FILE`, and `PQTK_REQUEST_ID`, and prints one `client: ...; tls: ...` line. The result is the negotiated group from the server log.

`endpoint` runs the clients of the repository against your server. The harness cannot read the log of your server, so the result is the report of each client: pass, or its error text. Each request has its own path (`/pqtk-compat-...`); find it in your log for the negotiated group. With no `--client`, it builds and runs each client, which takes long the first time.

## Limits

- A row is true for the tested version and date. Read both.
- Mobile clients (iOS, Android) need real devices.
- The harness tests clients. The [support matrix](support-matrix.html) covers servers.
- The harness makes no connection outside its Docker network, except when you target your own endpoint.
