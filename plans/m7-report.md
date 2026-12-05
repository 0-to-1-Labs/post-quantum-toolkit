# M7 report: the FIPS variant

Date: 2026-12-04. Status: built and tested on linux/arm64 and linux/amd64. Committed as `c2086e9`. Not released.

## 1. What exists now

| Task | Result | Proof |
|---|---|---|
| M7.1 facts | `specs/00-context.md` section 4.7. The module is the OpenSSL FIPS Provider 3.5.9, CMVP certificate 5586. | P: the NIST certificate page and the security policy. T: a test build. |
| M7.2 design | `specs/01-pq-proxy-images.md`, "FIPS variant". | The user decided the module, the base image, the architectures, and the group order on 2026-12-04. |
| M7.3 build | Targets `nginx-fips` and `haproxy-fips` in `images/Dockerfile`, for each release line. The startup steps are in `images/_shared/pqtk-lib.sh` (`pqtk_fips`). | `tests/e2e/test_image_fips.py` (22 tests), the profile matrix on four FIPS lines, and the feature and settings tests on two. |
| M7.4 README | "The FIPS variant" in the nginx and HAProxy READMEs. | `tests/unit/test_readmes.py`. |
| Release | The plan of a release has a line per FIPS variant; the tag ends with `-fips`. | `tests/unit/test_release.py`. No release workflow ran with a FIPS line. |

## 2. What the tests show

- nginx and HAProxy in FIPS mode negotiate `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. The group order equals the standard image.
- A client with standalone `X25519` only is refused, in TLS 1.3 and TLS 1.2.
- `PQTK_FALLBACK_GROUPS=X25519` stops the FIPS variant with a reason. The standard image serves X25519 with the same setting (the control).
- A template with the group `X25519` fails the config check of the proxy itself.
- A changed module file, a config with the default provider, and a proxy check that accepts X25519 each stop the container before it listens.
- **One difference from the standard image:** the module has no ChaCha20-Poly1305. A client that offers ChaCha20 suites only cannot connect. The startup output and the README say so. IMG-R20 permits this difference.
- The proxy binary and the TLS library equal the files of the official image (IMG-R1).

## 3. Spec changes

- **IMG-R20** changed: both architectures; the same group order; the ChaCha20 difference; the `SecP256r1MLKEM768` rule is gone.
- **IMG-R32** new: the module comes from the source archive of the security policy, with a SHA-256 pin.
- **IMG-R33** new: the install step and the canary at each start; fail closed.
- **IMG-R34** new: standalone `X25519` and `X448` are refused.
- **IMG-R35** new: the claim text; no compliance claim.
- Open question 2 of spec 01 is answered.

## 4. Limits

- **The image is not FIPS 140-3 validated.** The certificate lists no container, no Debian 13, and no Linux on ARM. The startup output and the README say so on each start.
- `openssl fipsinstall` writes the integrity value at each start, so it does not detect a module file that changed before the start. The entrypoint compares the SHA-256 of the file with the value of the build for that. An attacker who can change the image can change both; the image signature is the control for that case.
- The archive checksum has one source: the OpenSSL release on GitHub. The address in the security policy redirects to the same file. The PGP signature of the archive is not checked.
- The self-test client is `pqtk-probe`. It is not the FIPS module.
- The module stays at 3.5.9 until a new certificate exists.

## 5. Test run

The complete end-to-end suite on linux/arm64, 2026-12-04: 1,055 passed, 2 failed, 111 skipped. The 2 failures were one test that lists the files an image adds; it did not know the three FIPS files. After the fix, that test file passes (12 passed). The complete suite did not run again after the fix.

CI (2026-12-04): run 47491248773 on commit `d681f89` passed all seven jobs, with the end-to-end suite on linux/amd64 and on linux/arm64. That commit holds M7 and the later changes.

## 6. Not verified

- A release or a rehearsal with a FIPS line.
- The build time of the module in CI. On this machine the first build takes about 4 minutes.
- The canary has no real failing proxy: no config makes a proxy with the module accept X25519. A stand-in for the proxy check tests the branch.
