# Test clients

Each directory is one TLS client for the compatibility tests (specs/05, "The first part"; plans/pki-part-1.md, task P1.6).
A client is three files: a `Dockerfile`, a one-request program, and `client.toml`.

The program gets three values in the environment:

- `PQTK_URL`: the base address, for example `https://server:8443`.
- `PQTK_CA_FILE`: a PEM file. The client trusts only the certificates in it.
- `PQTK_REQUEST_ID`: the path of the one request. The server log shows it.

A fourth value is optional: `PQTK_PQ=on`. The program then turns on the PQ setting that `client.toml` names under `[pq]`. A client with no such setting has no `[pq]` table.

`client.toml` can list more than one version of the client: each `[[versions]]` entry has a label and the name of a pinned base image in `images/_shared/versions.env`. The one Dockerfile builds each of them.

It prints one line `client: <name and version>; tls: <library and version>`, makes one HTTPS request to `$PQTK_URL/$PQTK_REQUEST_ID`, and exits 0 only when it got an HTTP answer. For a failure it prints the client's own error text.
The server access log is the source of truth. The exit code is a cross-check.

`client.toml` names the client and holds the result that the tests expect for each certificate chain. When a new client version changes a result, the test fails, and a person updates the file and the docs.
