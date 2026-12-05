# Roadmap

Date: 2026-12-03. Phase 1 has a full plan in `phase-1.md`. Phases 2 and 3 are outlines only.
Write a full plan for a phase before its build starts. Verify the facts for that phase first.

## Phase 1: get PQ TLS, configure it, prove it

Specs 11 (probe), 01 (proxy images), 02 (config generator), 06 (fallback monitor). See `phase-1.md`.

Phase 1 leaves these things for the later phases:

- A probe library with a stable JSON schema.
- `profiles.toml` and `support.toml`, with tested entries.
- Four signed proxy images with a self-test.
- A test harness that starts a server and asserts the negotiated group.

## New order (user decision, 2026-12-04)

Authentication moves up: spec 08 goes ahead of the remaining Phase 2 and Phase 3 work. The table and the reason are in `specs/README.md`, "Order of the remaining work". It replaces the Phase 2 and Phase 3 order below; the text below stays for its notes on each spec. The plan for spec 08, Part 1 is `pki-part-1.md` (2026-12-04; it waits for the user's approval).

## Phase 2: widen the reach

The order changed on 2026-12-03 (user decision): SSH moves to the front, VPN keys are new, and the PKI research moves up from Phase 3.

1. **Spec 07, SSH hardening.** First. It needs only the probe's SSH mode, and SSH carries the most sensitive credentials.
2. **Spec 05, client compatibility harness.** Needs the images and the probe.
   Its matrix tells users when `pq-required` is safe, and specs 02 and 09 cite it.
3. **Spec 08, Part 1 only: ML-DSA compatibility research.** It extends the spec 05 harness. Its result decides the scope of the Phase 3 PKI work.
4. **Spec 12, VPN pre-shared keys.** New. No fact in it is verified; the plan for it starts with the fact list. WireGuard first.
5. **Spec 03, distro remediation.** Needs the generator and the probe.
   Method A (sidecar container) reuses the Phase 1 images directly. Method B (static binary) needs a source build pipeline that Phase 1 does not have.
6. **Spec 04, Kubernetes delivery.** Needs the images and the generator.
   Known input from Phase 1 research: Envoy has no hybrid group by default and cannot refuse AES-128 in TLS 1.3; Traefik cannot log the group.

Items 1 and 4 need little from Phase 1 and can start in parallel with the late Phase 1 milestones (M5 to M7), if a second work stream exists.

Facts to verify before the Phase 2 plan: `00-context.md` section 10, items 8, 9, and 11, and all of spec 12, "Facts to verify".

## Phase 3: authentication and policy

1. **Spec 10, CI gate.** Needs the generator rules data and the probe. First task: decide between a new tool and rule packs for Checkov or Trivy. The cipher policy from `profiles.toml` is one more rule.
2. **Spec 09, guide and checker.** Needs the probe. Needs the spec 05 matrix for honest advice about old clients.
   It now has ten pages. Page 9 is the credential rotation runbook; it uses `pqtk-monitor exposure` from Phase 1.
3. **Spec 08, Parts 2 to 4: reference CA, dual-chain transition, Kubernetes.** Scope follows the Part 1 result from Phase 2.

Facts to verify before the Phase 3 plan: `00-context.md` section 4.6 and section 10, items 7, 10, and 12.

## Standing work, all phases

- Re-test `support.toml` entries on a schedule (GEN-R11). PQ support changes each month.
- Send the patches in `specs/upstream-gaps.md`. Remove each workaround when its patch ships.
- Rebuild images on upstream releases (IMG-R11, IMG-R12).
