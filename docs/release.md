# Releases

This page tells a maintainer how to make a release, and tells a user how to verify one.
The rules are in `specs/01-pq-proxy-images.md`, section "Release", and in `plans/phase-1.md`, section 8.

## What a release is

| Git tag | What it releases | Workflow |
|---|---|---|
| `images/<proxy>/v<n>` | The image of one proxy, for each release line, in GHCR and Docker Hub | `release-images.yml` |
| `pqtk-probe/v<x.y.z>` | The probe binary for three targets | `release-binaries.yml` |
| `pqtk-monitor/v<x.y.z>` | The monitor binary for three targets | `release-binaries.yml` |
| `pqtk-config/v<x.y.z>` | The Python package (wheel and source archive) | `release-binaries.yml` |

`<n>` is a whole number. It grows by one with each release of that proxy.
The version in a component tag must equal the version in `Cargo.toml` or `pyproject.toml`. The workflow stops when they differ.

An image tag is `<proxy-version>-<tls-lib><tls-lib-version>-pqtk<n>`, for example `1.31.10-openssl3.5.9-pqtk1`.
The workflow reads both versions from the built image. No image has the tag `latest`.

## Before the first release

A person must do these steps once. The workflows cannot do them.

1. Make the repository public, or accept that only people with access can pull the images and the release files.
2. Create a Docker Hub organization and an access token with push scope only.
3. Set the repository variable `DOCKERHUB_NAMESPACE`, and the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
4. For Homebrew: create the tap repository, then set the variable `HOMEBREW_TAP` and the secret `HOMEBREW_TAP_TOKEN`.
5. For Renovate: create a GitHub App as `renovate.yml` describes, then set `RENOVATE_APP_CLIENT_ID` and `RENOVATE_APP_PRIVATE_KEY`.

## Rehearse first

Three rehearsals exist. Use them in this order.

1. **On your machine, with nothing published.** `tools/release/rehearse.sh nginx` starts two registries on the loopback address. It builds the image, pushes it by digest, gives it a tag, copies it, compares the digests, signs it with a key made for the run, attests the SBOM, and verifies all of it. It needs Docker with Buildx, cosign, and crane. CI runs the same script on each push.
2. **In GitHub, to a test namespace.** Start `release-images` by hand (`workflow_dispatch`). It publishes to `ghcr.io/<owner>/test/<image>` and to `<namespace>/<image>-test` on Docker Hub. It makes no GitHub release. The signature is real, so the public Sigstore log gets an entry with the repository name.
3. **In GitHub, for a binary.** Start `release-binaries` by hand. It builds, signs, and verifies, and keeps the files as workflow artifacts. It makes no GitHub release. The Sigstore log gets an entry here also.

## Make a release

```
git tag images/nginx/v1 && git push origin images/nginx/v1
git tag pqtk-probe/v0.1.0 && git push origin pqtk-probe/v0.1.0
```

The image workflow does this, in order:

1. Two native runners build the image, with provenance and an SBOM, and push it to GHCR by digest with no tag.
2. Each runner pulls that digest and runs the profile matrix and the security tests against it. A failure stops the release. No tag exists yet.
3. One job joins the two digests under the release tag and copies the image to Docker Hub. It stops when the two digests differ.
4. It signs the digest in each registry, attests the SBOM of each platform, attaches GitHub build provenance, and verifies each signature.
5. It writes the GitHub release notes with the digest and the verify commands.

A failed run can leave an image with no tag in GHCR. No user can pull it by name. Delete it in the package settings.

## Verify an image

Take the digest from the release notes. Use the Git tag of the release in the identity.

```
cosign verify ghcr.io/<owner>/pqtk-nginx@sha256:<digest> \
  --certificate-identity https://github.com/<owner>/<repository>/.github/workflows/release-images.yml@refs/tags/images/nginx/v1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson ghcr.io/<owner>/pqtk-nginx@sha256:<digest> \
  --certificate-identity https://github.com/<owner>/<repository>/.github/workflows/release-images.yml@refs/tags/images/nginx/v1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/<owner>/pqtk-nginx@sha256:<digest> --repo <owner>/<repository>
```

The same commands work with the Docker Hub name. The digest is the same in each registry.
Run the image by digest, not by tag.

## Verify a binary or the Python package

```
sha256sum --check --ignore-missing SHA256SUMS
cosign verify-blob --bundle <file>.sigstore.json \
  --certificate-identity https://github.com/<owner>/<repository>/.github/workflows/release-binaries.yml@refs/tags/pqtk-probe/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <file>
gh attestation verify <file> --repo <owner>/<repository>
```

Each archive holds one static binary and the `LICENSE` file.
The Homebrew formula of a release pins the URL and the SHA-256 of each archive.

## Limits

- **The signature is classical.** Cosign 3.1.6 signs with ECDSA P-256 and offers ECDSA and RSA only. The signature proves who built the artifact today. It gives no protection against a future quantum computer. The project knows of no fix today.
- **One channel.** The digest in the release notes and the signature come from the same GitHub workflow. An attacker who controls the GitHub account can replace both. A second, independent channel for the digest does not exist yet.
- **The identity is the workflow file at a tag.** Verify with the full identity above. A check of the issuer alone accepts a signature from each GitHub repository.
- **Not tested yet:** the two GitHub workflows have not run. The local rehearsal covers the publish script with one platform and a local key. The first run in GitHub can show errors in the login, the keyless signature, the provenance step, and the Docker Hub copy.

## Updates

Renovate runs every 6 hours (`renovate.yml`, `renovate.json`). It opens a pull request for:

- a new digest of a pinned image. The pin gets the same digest in each file, in one pull request;
- a new release line of a proxy image, for example HAProxy 3.5;
- a new crate, Python package, or action.

A person merges. CI runs the full handshake tests on each pull request.
Renovate does not change the old nginx image of the TLS 1.0 tests, the OpenSSH test images, the Rust image, or a runner version.

A weekly job (`retest.yml`) runs the generator tests and the image profile matrix with the current upstream images, with no digest pin. A failure opens an issue.
