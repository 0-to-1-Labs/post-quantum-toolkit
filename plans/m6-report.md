# M6 report: release, signing, and automation (part 1: nothing published)

Date: 2026-12-04. Branch: `m1-thin-path`.

This part holds every step of M6 that publishes nothing. The steps that publish need the user; section 5 lists them.

## 1. What exists now

| Task | Built | Proof so far | Still open |
|---|---|---|---|
| M6.1 image release | `.github/workflows/release-images.yml`, `tools/release/publish-image.sh`, `python/pqtk_release` | Local rehearsal passes (section 2). 28 unit tests. `actionlint` and `zizmor` pass. | The workflow has not run in GitHub. No image is in GHCR or Docker Hub. |
| M6.2 binaries, Python package, Homebrew | `.github/workflows/release-binaries.yml`; the formula generator | A formula made from real archives passes `brew style` and `ruby -c`. The Linux export of the probe from the build stage works. | The workflow has not run. `cosign verify-blob`, `gh attestation verify`, and `brew install` are not tested. No tap repository exists. |
| M6.3 update automation | `renovate.json`, `.github/workflows/renovate.yml` (every 6 hours) | Renovate 45.15.1 local dry run on a copy with a stale `caddy:2` digest: it proposes the current digest for `versions.env` and `Dockerfile` on one branch. | No pull request was opened; that needs a GitHub App. Two rules that use update types cannot be seen in a local dry run. |
| M6.4 runbook and drill | `docs/security-fix-runbook.md` | — | The drill is not run. It needs a rehearsal run in GitHub. |
| M6.5 scheduled re-test | `.github/workflows/retest.yml` (weekly), `PQTK_UNPINNED` in the harness | A unit test for the unpinned mode. | Tested in GitHub on 2026-12-04; see section 2. |
| M6.6 rename | Done. | | The repository is `0-to-1-Labs/post-quantum-toolkit` since 2026-12-04. The schema `$id` values use that name. The former repository `dark-knight` stays private. |

Also new: `docs/release.md` (how to release, how to verify, limits), a CI job `release-rehearsal`, and the pin `REGISTRY_IMAGE`.

## 2. The local rehearsal

`tools/release/rehearse.sh nginx` on macOS arm64 with Colima, cosign 3.1.6, and crane 0.22.1:

1. Two registries (distribution 3.1.3) on the loopback address.
2. Buildx builds `pqtk-nginx` with `--provenance=mode=max --sbom=true` and pushes by digest, with no tag.
3. `pqtk_release image-tag` reads the versions from the pulled digest: `1.31.10-openssl3.5.9-pqtk1`.
4. `publish-image.sh` joins the digest under the tag, copies it with `crane copy`, and compares the digests: equal.
5. It signs with `cosign sign --recursive`, attests the SPDX SBOM that BuildKit made, and verifies both in each registry.
6. A second key fails the verify step. So the verify step is a real check.

Result: PASS, 75 seconds with a warm cache.
The same script passes on a Linux x86_64 runner: CI run 47411452110, job `release-rehearsal`, commit `54a2caa`. All seven jobs of that run pass.

Differences from the real release: one platform, not two; a local key, not keyless; no transparency log; plain HTTP registries; no GitHub provenance step. Each difference is a place where the first real run can fail.

### In GitHub (2026-12-04)

The repository moved to `0-to-1-Labs/post-quantum-toolkit` and is public. The commit author address is the GitHub no-reply address.

- **Binary rehearsal: pass.** Run 47433219657, `pqtk-probe`, three targets. Checked from a Mac, outside GitHub:
  `shasum -c SHA256SUMS` passes for the three archives; `cosign verify-blob` (cosign 3.1.6) passes for `SHA256SUMS` and one archive; a wrong identity fails; `gh attestation verify` finds one SLSA provenance statement for the archive; the macOS binary prints `pqtk-probe 0.1.0`.
  The certificate identity of a rehearsal ends with `@refs/heads/<branch>`. A release ends with `@refs/tags/<tag>`.
- **Python package rehearsal: pass.** Run 47434009981, `pqtk-config`.
- **Monitor rehearsal: pass.** Run 47465649568, `pqtk-monitor`, three targets.
- **Forced failure of the re-test (M6.5): pass.** Run 47465644594 opened issue 1. Run 47465759917 added a comment to it and opened no second issue. The issue is closed.
- **A real re-test run found a defect in the tests.** Run 47466109177 failed 25 tests and opened issue 2: `Unable to find image 'pqtk-probe:dev'`. The config tests ran the probe and did not build its image; they passed in CI only after another test file. The harness fixture now builds the image. Run 47466709196 passes with the current upstream images: 325 passed, 44 skipped. Issue 2 is closed.
- The workflows `retest` and `renovate` were not listed by GitHub, so their schedules did not run. A push that changed each file fixed it.
- **Image rehearsal: not run.** Run 47433128223 stopped in the `plan` job: `not a valid registry namespace: ''`. The variable `DOCKERHUB_NAMESPACE` does not exist yet. The stop is correct (fail closed); no image was built or pushed.
- GitHub lists a workflow that has only tag and manual triggers after a push changes its file. The first push of a repository did not list it.

## 3. Spec and plan changes

- `specs/01-pq-proxy-images.md`: new section "Release". IMG-R16 changed (the workflow reads the versions). New: IMG-R29 (test the pushed digest before the tag), IMG-R30 (stop on different digests), IMG-R31 (a manual run reaches the test namespace only). New open question 6 (the second channel for the digest).
- `specs/02-config-generator.md`: GEN-R11 changed (weekly, no digest pin, one issue).
- `plans/phase-1.md`: fact 19 partly done.

## 4. Facts

| Fact | Level | Source |
|---|---|---|
| Cosign 3.1.6 signs with ECDSA P-256 by default; it offers ECDSA and RSA only. | P | `doc/cosign_sign-blob.md` at tag `v3.1.6` |
| Cosign 3 signs with no transparency log only through a signing config with no service; `--tlog-upload=false` alone is refused. | T | The rehearsal |
| With one platform, `docker buildx imagetools inspect` gives `.SBOM.SPDX`; with more, `.SBOM` has a key per platform. | T for one platform; the other form is not tested | The rehearsal |
| Renovate 45 needs a newer Node.js than 22; the container image works. | T | Local run |
| On 2026-12-04 upstream has HAProxy 3.5 and Envoy 1.40 tags. | T (Renovate lookup) | The dry run |
| Sigstore's plans for a PQ signature. | Not verified | — |

## 5. What needs the user

State on 2026-12-04, after the user's answers.

1. **Rehearsal in GitHub**: approved. The binary and Python parts passed (section 2). The image part waits for item 2.
2. **Docker Hub**: open. The user makes the organization and the token; `docs/release.md`, "Setup, step by step".
3. **Visibility**: done. The repository is public.
4. **A tap repository** for Homebrew, and its token: open; same guide.
5. **A GitHub App for Renovate**: open; same guide.
6. **The second channel for the digest** (spec 01, open question 6): open. The plan named the Git tag message. That cannot work: the tag exists before the build.
7. **New upstream lines** (HAProxy 3.5, Envoy 1.40): the pins stay until the first image rehearsal passes. Then Renovate opens one pull request per line, and the tests decide. This keeps one change per test run, and it tests Renovate with a real update.

## 6. Review (`crypto-change-review`)

- No new cryptography; cosign and Sigstore do the signing. Pass.
- No change to a profile, a template, or a self-test. Pass.
- Proof: the release tests the pushed digest (IMG-R29). The workflow has not run. Open.
- Keys: the rehearsal key is made per run in a temporary directory and deleted. No key is in the repository. Pass.
- Supply chain: each action is pinned by commit SHA. Open: the Renovate container is pinned by version, not by digest; the crane installer action does not state a checksum check (not verified).
- Claims: the release notes and `docs/release.md` state that the signature is classical and that the digest has one channel. Pass.

## 7. Not verified

- `release-images` in GitHub, and a release from a tag in either release workflow.
- `renovate` in GitHub. It needs the GitHub App.
- Docker Hub with cosign 3 signatures and attestations (OCI referrers).
- `gh attestation verify` for an image in Docker Hub.
- `brew install` from a tap.
- The 48-hour target of IMG-R12, and the upstream part of that time.
