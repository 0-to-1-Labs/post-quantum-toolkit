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

## Verify the digests with the hash-based signature

Each release holds two more files: `DIGESTS` and `DIGESTS.sig`. `DIGESTS` has one line per image tag and per archive, with its SHA-256 digest. The public key is `pqtk-release.pub` in the repository.
You need OpenSSL 3.5 or later. The macOS system `openssl` is too old.

```
openssl pkeyutl -verify -in DIGESTS -pubin -inkey pqtk-release.pub -sigfile DIGESTS.sig
```

Or, with the script of the project: `tools/release/digests.sh verify DIGESTS pqtk-release.pub`.
Then compare the digest that you pull with the line in `DIGESTS`. Do this check also when the cosign check passes: the cosign signature is classical.

## For the maintainer: sign the digests

Do these steps on your own machine, after the release workflow ends. Do not put the key in GitHub.

1. Once: `tools/release/digests.sh keygen pqtk-release.key pqtk-release.pub`. Keep `pqtk-release.key` offline. Commit `pqtk-release.pub`. Publish the fingerprint that the command prints on the second site.
2. Write `DIGESTS` from the release notes. A line is `image <ghcr repository> <docker hub repository> <tag> sha256:<digest>` or `file <name> sha256:<digest>`.
3. Download the archives into the same directory. Run `tools/release/digests.sh check DIGESTS`. It reads each image digest from both registries with `crane` and computes each file digest. It stops at the first difference. Run the cosign commands above also.
4. `tools/release/digests.sh sign DIGESTS pqtk-release.key`. A signature has 29,792 bytes.
5. Add `DIGESTS` and `DIGESTS.sig` to the GitHub release, and commit them under `releases/<tag>/`.

Turn on two platform rules also: immutable releases in the GitHub repository settings, and immutable tags in each Docker Hub repository. GHCR has no such setting; the digest pin covers it.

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

- **The cosign signature and the provenance are classical.** Cosign 3.1.6 signs with ECDSA P-256 and offers ECDSA and RSA only. Every key behind a keyless signature is classical also: the Sigstore certificate authority, its log, and the GitHub identity token. An attacker who can attack classical signatures can forge such a signature. No released cosign has a PQ signature (read 2026-12-04; `specs/upstream-gaps.md`, UG-11).
- **What does not depend on a signature: the digest.** A SHA-256 digest names one content. If you have the right digest, you have the right image or file. So pin by digest, and get the digest from the signed `DIGESTS` file below.
- **The second channel is a person and an offline key.** A maintainer checks each release from outside GitHub and signs the file `DIGESTS` with an SLH-DSA key that is not in GitHub. SLH-DSA is a hash-based signature. This channel fails if the maintainer signs a wrong digest, or if you take the public key from a place that an attacker controls. Compare the key fingerprint with the second site that the project names.
- **Not done yet (2026-12-04):** the release key does not exist. The project owner makes and holds the key. Before the first release, `pqtk-release.pub` goes into the repository, and its fingerprint goes on a website of the organization that is not on GitHub. This page will name that address. The sign and verify commands are tested with OpenSSL 3.5.9.
- **The identity is the workflow file at a tag.** Verify with the full identity above. A check of the issuer alone accepts a signature from each GitHub repository.
- **Tested in GitHub (2026-12-04):** a rehearsal of `release-binaries` for `pqtk-probe` and for `pqtk-config`. The checksums, the cosign signature, and the provenance verify from a machine outside GitHub.
- **Not tested yet:** `release-images` in GitHub, a release from a tag, and `brew install`. The local rehearsal covers the publish script with one platform and a local key. The first image run in GitHub can show errors in the login, the keyless signature, and the Docker Hub copy.

## Updates

Renovate runs every 6 hours (`renovate.yml`, `renovate.json`). It opens a pull request for:

- a new digest of a pinned image. The pin gets the same digest in each file, in one pull request;
- a new release line of a proxy image, for example HAProxy 3.5;
- a new crate, Python package, or action.

A person merges. CI runs the full handshake tests on each pull request.
Renovate does not change the old nginx image of the TLS 1.0 tests, the OpenSSH test images, the Rust image, or a runner version.

A weekly job (`retest.yml`) runs the generator tests and the image profile matrix with the current upstream images, with no digest pin. A failure opens an issue.

## Setup, step by step

All `gh` commands run in the repository directory. Each `gh secret set` asks for the value; the value does not go into the shell history.

### Docker Hub

1. Sign in at hub.docker.com. Create an organization (the free plan is enough for public images). Its name is the namespace.
2. Create the six repositories, each public: `pqtk-nginx`, `pqtk-haproxy`, `pqtk-caddy`, `pqtk-envoy`, and for the rehearsal the same names with `-test` at the end. A push can also create a repository, but then check that it is public.
3. Create an access token: account settings, "Personal access tokens", scope "Read & Write". Give it an expiry date. An organization access token is better if your plan has it: it can name the repositories.
4. Set the values:

   ```sh
   gh variable set DOCKERHUB_NAMESPACE --body <organization>
   gh secret set DOCKERHUB_USERNAME
   gh secret set DOCKERHUB_TOKEN
   ```

5. Start the rehearsal: `gh workflow run release-images.yml -f proxy=nginx -f n=1`.

The token can push to every repository of the user. Use a user that owns nothing else.

### Renovate

1. In the organization settings, open "Developer settings", "GitHub Apps", "New GitHub App".
2. Give it a name and any homepage URL. Turn the webhook off.
3. Repository permissions: Contents, Pull requests, Issues, and Workflows, each "Read and write". No other permission.
4. Choose "Only on this account". Create the app.
5. On the app page, copy the client ID, and generate a private key. A `.pem` file downloads.
6. Open "Install App" and install it on this repository only.
7. Set the values, then delete the `.pem` file:

   ```sh
   gh variable set RENOVATE_APP_CLIENT_ID --body <client-id>
   gh secret set RENOVATE_APP_PRIVATE_KEY < <file>.pem
   ```

8. Test with no pull request: `gh workflow run renovate.yml -f dry_run=true`.

### Homebrew

1. Create a public repository `<owner>/homebrew-pqtk`, with a README so that it has a first commit.
2. Create a fine-grained personal access token for that one repository: Contents and Pull requests, each "Read and write". Give it an expiry date.
3. Set the values:

   ```sh
   gh variable set HOMEBREW_TAP --body <owner>/homebrew-pqtk
   gh secret set HOMEBREW_TAP_TOKEN
   ```

A release from a tag then opens a pull request in the tap. A rehearsal does not. After the merge: `brew install <owner>/pqtk/pqtk-probe`.

