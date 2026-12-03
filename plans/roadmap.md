# Roadmap

Date: 2026-12-02. Phase 1 has a full plan in `phase-1.md`. Phases 2 and 3 are outlines only.
Write a full plan for a phase before its build starts. Verify the facts for that phase first.

## Phase 1: get PQ TLS, configure it, prove it

Specs 11 (probe), 01 (proxy images), 02 (config generator), 06 (fallback monitor). See `phase-1.md`.

Phase 1 leaves these things for the later phases:

- A probe library with a stable JSON schema.
- `profiles.toml` and `support.toml`, with tested entries.
- Four signed proxy images with a self-test.
- A test harness that starts a server and asserts the negotiated group.

## Phase 2: widen the reach

Order by dependency. Each item starts only when its inputs from Phase 1 are released.

1. **Spec 05, client compatibility harness.** Needs the images and the probe.
   Do it first: its matrix tells users when `pq-required` is safe, and specs 02 and 09 cite it.
2. **Spec 03, distro remediation.** Needs the generator and the probe.
   Method A (sidecar container) reuses the Phase 1 images directly. Method B (static binary) needs a source build pipeline that Phase 1 does not have.
3. **Spec 04, Kubernetes delivery.** Needs the images and the generator.
   Known input from Phase 1 research: Envoy has no hybrid group by default, and Traefik cannot log the group.
4. **Spec 07, SSH hardening.** Needs the probe SSH mode only. It can run in parallel with items 1 to 3.

Facts to verify before the Phase 2 plan: `00-context.md` section 10, items 8, 9, and 11.

## Phase 3: authentication and policy

1. **Spec 10, CI gate.** Needs the generator rules data and the probe. First task: decide between a new tool and rule packs for Checkov or Trivy.
2. **Spec 09, guide and checker.** Needs the probe. Needs the spec 05 matrix for honest advice about old clients.
3. **Spec 08, private PKI with ML-DSA.** Needs the images and the probe. Do the compatibility research first; it decides the scope.
   Known input from Phase 1 research: see the ML-DSA line for rustls in `00-context.md` section 4.1.

Facts to verify before the Phase 3 plan: `00-context.md` section 4.6 and section 10, items 7, 10, and 12.

## Standing work, all phases

- Re-test `support.toml` entries on a schedule (GEN-R11). PQ support changes each month.
- Send the patches in `specs/upstream-gaps.md`. Remove each workaround when its patch ships.
- Rebuild images on upstream releases (IMG-R11, IMG-R12).
