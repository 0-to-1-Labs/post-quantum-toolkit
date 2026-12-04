# The Claude Code skill

The toolkit ships a skill for [Claude Code](https://claude.com/claude-code). With the skill, Claude knows how to use the PQTK tools for you, and how to report a result with its limits.

You ask in plain words. Claude runs the tools and quotes the evidence.

## What you can ask

- "Is api.example.com post-quantum?"
- "Give me the nginx settings for PQ key exchange. I run nginx 1.31 on Debian 13."
- "Put a PQ TLS proxy in front of my service on port 3000."
- "Which clients in this access log still use a classical key exchange?"
- "Is my SSH bastion PQ?"
- "What does this `pqtk-probe` output mean?"

## What the skill makes Claude do

| Rule | Why |
|---|---|
| Answer from a real handshake, and quote the negotiated group. | A config that looks right is not proof. |
| Say "no result" when a tool could not connect. | A guess is false assurance. |
| Name the limits that apply to each result. | A pass covers less than people think. See [Limits](limits.md). |
| Never say "quantum safe" or "compliant". | No tool can keep that promise. |
| Probe only the hosts that you name. | The tools make ordinary connections, and only to your targets. |
| Show a config and ask before a change to a live server. | A reload is a production change. |

## Install it

The skill is in `skills/pqtk/` of this repository. There are three ways to install it.

### As a plugin

This repository is a Claude Code plugin and its own marketplace. In Claude Code:

```
/plugin marketplace add <owner>/<repo>
/plugin install pqtk@pqtk
```

<!-- TODO: replace <owner>/<repo> with the public repository path when it exists. -->

The skill is then `/pqtk:pqtk`. Claude also loads it by itself when your question fits.

### For one project

Copy the skill into the project. Everyone who works in that project gets it.

```
mkdir -p .claude/skills
cp -R /path/to/pqtk/skills/pqtk .claude/skills/pqtk
```

### For yourself

```
mkdir -p ~/.claude/skills
cp -R /path/to/pqtk/skills/pqtk ~/.claude/skills/pqtk
```

In both cases the skill is `/pqtk`.

## What the skill needs

The skill works best when the tools are available: `pqtk-probe` and `pqtk-config` on your `PATH`, or Docker with a PQTK proxy image, or a checkout of this repository.
With no PQTK tool, Claude uses `openssl` 3.5 or later and says that the check is weaker.
With no tool at all, Claude tells you what to install. It does not answer the question from memory.

## What is in the skill

| File | Content |
|---|---|
| `skills/pqtk/SKILL.md` | The procedure: find the tools, select the task, report the result. |
| `skills/pqtk/reference/commands.md` | The commands of each tool, and the `openssl` fallback. |
| `skills/pqtk/reference/results.md` | How to read each field of a result. |
| `skills/pqtk/reference/limits.md` | What the toolkit does not do, per server and per tool. |

## Limits

- The skill gives Claude a procedure. It does not add a tool. A check is only as good as the tool that ran.
- The version facts in the skill have a test date. The probe result is the proof, not the skill's table.
- Claude runs commands on your machine with your permissions. Read each command before you approve it.
