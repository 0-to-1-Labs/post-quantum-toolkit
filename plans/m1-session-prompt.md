# Prompt for the first implementation session

Paste the text below into a new session in this repository.

---

Build milestone M1 of the Phase 1 plan. M1 is the thinnest end-to-end path: one `pqtk-nginx` image, the `compat` profile, and a probe that proves the negotiated group. Stop at the M1 gate. Do not start M2.

**Read these first, in this order:**

1. `CLAUDE.md`: the hard rules and the workflow.
2. `plans/phase-1.md`: sections 1 to 4, milestone M1, and sections 6, 7, 10, and 11.
3. `specs/00-context.md`: sections 4.2 to 4.2.4, 6, 7, and 12. Section 12 is the test record that M1 rests on.
4. `specs/11-shared-probe.md` and `specs/01-pq-proxy-images.md`, in full.

**The scope is tasks M1.1 to M1.7, in that order.** Each task in the plan names its requirement IDs and the test that proves it.

- Write the test before the code. For every TLS test, assert the exact negotiated group from a real handshake.
- Use two independent clients for each group assertion: `pqtk-probe` and `openssl s_client` from an OpenSSL 3.5 container.
- Run the `crypto-change-review` skill before you call M1.3, M1.4, M1.5, or M1.6 done.
- If a spec is wrong or incomplete, change the spec first with the `write-spec` skill. Tell me which requirement IDs changed.
- If a fact in the plan fails in a test, stop that task and tell me. Do not work around it.

**Facts you can rely on.** They were tested on 2026-12-02 and 2026-12-03 on linux/arm64:

- `nginx:mainline` links OpenSSL 3.5.9 and negotiates `X25519MLKEM768`. No source build is necessary.
- The `compat` group list needs the `/` tuple separator: `X25519MLKEM768:SecP256r1MLKEM768/secp384r1`. With `:` only, a client that sends a classical key share gets a classical handshake.
- `openssl s_client` prints `Negotiated TLS1.3 group: …` for hybrid groups and `Peer Temp Key: …` for classical groups. Match both.
- nginx `$ssl_curve` logs the group by name. The log needs a real HTTP request.
- rustls 0.23.47 with aws-lc-rs: `negotiated_key_exchange_group()` returns the group. Set the offered groups through a copy of `default_provider()` with `kx_groups` changed.

Verify each of these again in your first test. A fact that was true on 2026-12-03 can be false today.

**Facts that are not verified, and that M1 touches:**

- The linux/amd64 image. Build for arm64 only in M1 and say so.
- The rustls API for a per-connection cipher suite list. M1 does not need it; do not add the cipher check yet.
- Whether nginx applies `ssl_ecdh_curve` from a non-default `server` block. Use one `server` block.

**Out of scope for M1.** Do not build these, even if they look easy:

- The `pq-only` and `classical-only` modes, the `pq-required` and `cnsa` profiles, the cipher check, certificate strength, SSH, and `--cross-check` (M2).
- The other three images, the `PQTK_*` variables beyond what M1.5 needs, multi-arch builds, and signing (M3, M6).
- The generator, the monitor, the release workflows, and the FIPS variant.

Design the M1 code so M2 can add these with no rewrite. Keep every `pqtk-` name behind one constant per language; the name is a placeholder.

**Environment.**

- The host has no Rust toolchain. Ask me before you install one. Until then, build and test in a pinned `rust` container.
- Docker runs through Colima. Start it with `colima start alexbuild`. Stop it when you finish, and run `docker context use default`.
- A bind mount works for paths under `/Users`. It does not work for the scratchpad under `/private/tmp`; use `docker cp` or a `COPY` in a Dockerfile there.
- Python: `uv`, `ruff`, `pytest`, `mypy --strict`. Rust: `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check`.
- Pin every base image by digest and every action by commit SHA. Commit `Cargo.lock` and `uv.lock`.
- The license is Apache-2.0. Add the `LICENSE` file in M1.1.

**Git.**

- The branch `specs-and-phase-1-plan` has one commit, `dc4f05d`. Later spec and plan changes are not committed, and `CLAUDE.md` and `.claude/` are not tracked. Run `git status` first and ask me how to handle them before you make a branch.
- Work on a new branch for M1. Commit only when I ask.

**The NSA advisory (task M0.1).** If a PDF of the advisory is in the repository folder, do M0.1 before M1: read it, correct `specs/00-context.md` sections 1.2 and 1.3, and report each difference from the press quotes. If no PDF is there, skip M0.1 and tell me. Do not fetch it yourself; the NSA and defense.gov servers refuse automated clients, and you must not work around the block. Never commit the PDF.

**When M1 is done, give me a report with these parts:**

1. The demo from the plan, run by you, with the real output: the self-test line, the probe JSON, the `openssl s_client` line, and the access log line.
2. The fail-closed proof from M1.6: the exit code and the printed reason.
3. A table: each M1 requirement ID, the test that covers it, and pass or fail.
4. The `crypto-change-review` result.
5. Every spec change, with requirement IDs.
6. Everything that differs from the plan, and every fact that you could not verify.
7. What M2 needs from me before it starts.

Write the report to `plans/m1-report.md`. Do not publish anything to a hosted link.
