---
name: write-spec
description: Create or change a spec in the specs/ directory of this project. Use this when the user asks for a new spec, when a plan or implementation shows that a spec is wrong or incomplete, when an open question in a spec gets an answer, or when a requirement must be added, changed, or removed. Specs are the source of truth here, so use this before the code changes, not after.
---

# Write or change a spec

A spec must give a new session everything it needs to plan the work with no other context.
Assume the reader has not seen this conversation and knows only what `specs/00-context.md` and the spec say.

## Template

Each spec uses these sections, in this order:

```
# NN — Title
Prefix: `XXX`. Language: ... Phase: N. Depends on: ...

## Problem              What is wrong today, and for whom. Three to five sentences.
## Users                Who uses this. One line each.
## Goals                What success means. Bullets.
## Non-goals            What this spec will not do. Bullets.
## Existing work        Tools and projects that overlap. Name the first task if reuse is possible.
## Design               Components, interfaces, data formats, flows. Use tables and examples.
## Requirements         Numbered, testable statements with IDs.
## Security requirements
## Validation           How to prove each group of requirements.
## Upstream plan        What to contribute, and where.
## Open questions       Numbered. Each one blocks or shapes a decision.
## Facts to verify      Pointers into 00-context.md section 10, plus spec-specific items.
```

## Rules for requirements

- One requirement, one testable statement. Use "The <thing> <does what>."
- Give each an ID: prefix, `-R`, number (`IMG-R4`). Never reuse or renumber an ID. Mark a removed requirement "Removed" and keep the line.
- If you cannot name a test for it, it is a goal, not a requirement.
- Do not put a version number or default behavior in a requirement unless it is verified. Use the `verify-upstream-fact` skill.

## Rules for content

- Shared facts go in `00-context.md`, once. A spec refers to them by section. Do not copy them.
- Profiles are defined in `00-context.md` section 6 only.
- Label each uncertain statement: "reported", "not verified", or "inference".
- State limits plainly. Do not claim a tool makes a system "quantum safe".
- Follow the user's writing style: short sentences, active voice, one term per meaning.

## Steps to change a spec

1. Read the spec and `00-context.md`.
2. Make the change. Keep IDs stable.
3. If the change answers an open question, move the answer into Design and delete the question.
4. If the change affects another spec, update that spec and the dependency column in `specs/README.md`.
5. If a new fact is involved, verify it and record its confidence.
6. Tell the user which requirement IDs changed.

## Steps to add a spec

1. Pick the next number and a three-letter prefix not in use.
2. Check `00-context.md` section 5, "Existing tools". If a tool already does the job, write the spec as a contribution plan.
3. Fill every section of the template. Write "None" where a section is empty.
4. Add a row to the table in `specs/README.md`.
