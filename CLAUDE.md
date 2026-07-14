# insight-harness

A shareable harness-profile skill for **Claude Code** and **OpenAI Codex CLI**. It
generates a single-file HTML report of your local agent setup — skills, tools,
tokens, plugins, hooks, safety posture — for upload to
[insightharness.com](https://insightharness.com). Distributed as a Claude Code
plugin (`.claude-plugin/`); the skill itself lives under `skills/insight-harness/`
(one Python script + an HTML template, no build step, no external installs).

## Workflow — Compound Engineering

This repo uses the Compound Engineering loop as its default build workflow:

- `/ce-brainstorm` → `/ce-plan` (writes `docs/plans/`) → `/ce-work` → review.
- `/ce-compound` after a fix — captures the solution into `docs/solutions/`
  (searched by the `learnings-researcher` agent). **`docs/solutions/` is this
  repo's memory of record** — check it before solving, add to it after.
- **Review gate: Codex.** `codex exec --sandbox read-only` on staged changes
  before every PR. CE is Claude-Code-only and does not run under Codex, so Codex
  stays the review gate. `/ce-review` (Claude persona review) is optional and
  complementary, not a replacement.

## Commands

- test: `python3 -m pytest skills/insight-harness/scripts/` (bare pytest, no config file)
- No build/lint step — pure Python + HTML template.

## Conventions

- Feature branch per task off `main`; PR; squash-merge. Never commit to `main`.
- Targets BOTH Claude Code (`~/.claude`) and Codex (`~/.codex`); keep both report
  shapes in sync when adding signals.
- Privacy-first: the report is generated locally and PII is scrubbed before
  publish — never weaken the scrub (`skills/insight-harness/scripts/test_pii_scrub.py`,
  `skills/insight-harness/scripts/test_hook_command_scrub.py` guard this).
