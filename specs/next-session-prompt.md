# Prompt for the planning session

Paste the text below into a new session in this repository.

---

I want an implementation plan for this project. The project builds open source tools that help startups and enterprise teams move to post-quantum (PQ) cryptography fast. The first target is TLS.

**Background.** On 2026-12-01 and 2026-12-02, NSA, CISA, and eight large technology companies told organizations to accelerate the move to PQ cryptography. A prior session researched this and wrote eleven specs. No code exists yet. That session ran no tests, and most of its facts about software support come from secondary sources.

**Read these first, in this order:**

1. `specs/README.md`: the index, the dependencies, and the three phases.
2. `specs/00-context.md`: the shared facts, the profiles, the known limits, and section 10, "Verify before build".
3. Every spec in `specs/`, 01 to 11.

**What I want from this session:** a plan for Phase 1 that I can approve and that a later session can execute. Phase 1 is specs 11 (probe), 01 (proxy images), 02 (config generator), and 06 (fallback monitor). Write the plan to `plans/phase-1.md`. Add a short outline for Phases 2 and 3 in `plans/roadmap.md`, with no task detail.

**Do this work before you write the plan.** The plan depends on the answers, and a plan built on a wrong fact wastes the build.

1. **Verify the facts that Phase 1 depends on.** Use the `verify-upstream-fact` skill. Section 10 of `00-context.md` lists them; items 1 to 7 matter for Phase 1. Run real containers and real handshakes where you can, with the `verify-pq-handshake` skill. Update the confidence levels in `00-context.md` with what you find.
2. **Answer the reuse questions.** Each Phase 1 spec names an existing tool to check first: pqcscan for the probe, and the Mozilla SSL Configuration Generator for the config generator. Read their source and decide: wrap, contribute, or build new. I contribute upstream, so prefer that when the gap is small.
3. **Answer the open questions you can answer by research or test.** Each spec ends with a list. Record each answer in the spec with the `write-spec` skill.

**Then ask me** about the open questions that need my decision. Ask them together, in one round. I expect these at least: the image registry, OpenSSL or AWS-LC for nginx and HAProxy, whether a FIPS variant is in version 1, and the project and binary names (`pqtk-` is a placeholder).

**What the plan must contain:**

- Milestones in build order, each with a demo I can run myself.
- Tasks under each milestone. Each task names the requirement IDs it covers (example: `IMG-R4`) and the test that proves it.
- The first milestone must be the thinnest end-to-end path: one nginx image, one profile, and a probe that proves the negotiated group. I want proof that the core idea works before the plan widens.
- The repository layout, the CI design, and the release and signing process.
- A list of every requirement in the Phase 1 specs, mapped to a task or marked "deferred" with a reason.
- A list of risks, and of facts that are still not verified after your research.
- A list of upstream contributions found, in `specs/upstream-gaps.md`.

**Constraints.** `CLAUDE.md` has the hard rules. Three matter most for the plan:

- Write no cryptographic code, and fork nothing. Use unmodified upstream software.
- A thing is "PQ" only when a test shows the negotiated algorithm on a real handshake.
- If you find that a spec is wrong, change the spec first and tell me which requirement IDs changed.

**Languages:** Rust for the probe and the monitor. Python for the generator and the test harnesses.

Do not write implementation code in this session, except for small throwaway tests that verify a fact. Put those in the scratchpad, not in the repository. Do not commit; I will review first.

One limit to know: the NSA and defense.gov servers refuse automated clients. Do not work around the block. If you need the advisory text, ask me to download the PDF.
