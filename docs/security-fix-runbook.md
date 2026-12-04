# Runbook: a security fix in an upstream proxy or TLS library

The goal is IMG-R12: a new signed image in both registries within 48 hours of the upstream fix.
Use this page when nginx, HAProxy, Caddy, Envoy, OpenSSL, Go, or BoringSSL publishes a security fix that an image contains.

## What the project controls, and what it does not

The images are thin layers on the official images. The project does not build the proxy or the TLS library.
So the clock has two parts:

| Part | Who controls it | Typical time |
|---|---|---|
| Upstream tags the fix; the official image gets the fix | Docker Official Images, Debian, the proxy project | Not measured yet |
| The project rebuilds, tests, signs, and publishes | This project | Not measured yet; the target is under 2 hours |

If the official image is late, the project cannot meet 48 hours with this design. Say so in the advisory. Do not build a proxy from a patch by hand; that breaks hard rule 2.

## Steps

Write down the time of each step. The drill record at the end uses the same list.

1. **Confirm the fix (T0).** Read the upstream advisory. Note the fixed version and the time of the upstream tag. Check which images contain the component: `docker run --rm --entrypoint nginx <image> -V`, `haproxy -vv`, `caddy version`, `envoy --version`.
2. **Wait for the official image, and check it (T1).** Pull the tag of the pin and read the version from the binary. Do not trust the tag name.
   ```
   docker pull nginx:mainline
   docker run --rm --entrypoint nginx nginx:mainline -V
   ```
3. **Get the pull request (T2).** Renovate opens it within 6 hours of the new digest. To start it now, run the `renovate` workflow by hand with `dry_run` off. With no Renovate: change the digest of the pin in `images/_shared/versions.env` and in `images/Dockerfile` in one commit; a unit test fails when the two differ.
4. **Let CI prove it (T3).** The full handshake tests run on both architectures. Do not merge on a red run. If a test fails because upstream changed a default, that is a finding: fix the template or the data first, with the `crypto-change-review` checklist.
5. **Merge and tag (T4).** Find the last release number of the proxy with `git tag --list 'images/nginx/v*'`. Add one.
   ```
   git tag images/nginx/v<n+1> && git push origin images/nginx/v<n+1>
   ```
6. **Watch the release workflow (T5).** It tests the pushed digest again, copies it, signs it, and verifies the signatures. It stops by itself on each failure.
7. **Verify as a user (T6).** Run the verify commands of the release notes for each registry, from a machine that is not the runner. Run the image by digest and read the startup line: it names the new version.
8. **Tell the users.** Add a line to the release notes: the upstream advisory, the fixed version, the old tags that have the flaw, and the new tag and digest. Do not delete the old tags; a deployment that pins a digest must keep its pull.

## If a step fails

- **The official image has no fix after 24 hours.** Tell the users which workaround upstream gives. Open an issue at the image's repository with the evidence. Record the gap in `specs/upstream-gaps.md`.
- **The release workflow fails after the push by digest.** No tag exists, so no user gets the image. Fix the cause and push a new tag number. Do not move a tag.
- **The digests differ between the registries.** The workflow stops before it signs. Delete the Docker Hub tag by hand and run again with a new number.
- **A published image is bad.** Publish a fixed image with a higher number and say so in the release notes of both. Do not replace a tag.

## Drill record

Run a drill before the first public release, and each 6 months after it. Use a rehearsal run (`workflow_dispatch`), which publishes to the test namespace only.

| Date | Component | T0 upstream tag | T1 official image | T2 pull request | T3 CI green | T4 tag | T5 signed in both registries | T6 verified | Total from T0 | Total from T1 |
|---|---|---|---|---|---|---|---|---|---|---|
| Not run yet | | | | | | | | | | |

A partial measure exists (2026-12-04): the local rehearsal of one image takes 75 seconds on a laptop, with a warm build cache and two local registries. It covers build, push, join, copy, compare, sign, attest, and verify for one platform. The handshake tests and the real registries are not in that number.
