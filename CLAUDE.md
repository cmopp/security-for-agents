# Security for Agents (v2) — project instructions

## What this is

A short, hands-on course on **security *for* agents**: given an agent built to automate some task, not necessarily a security one, how do you guarantee the task is accomplished without security abuse by the agent itself or by a malicious or inadvertent entity, human or not. The distinction from *security by agents* is the framing of the whole course.

The student is Carlos. The course must read as a deliberate, teachable piece of work that someone else could follow. The gap it closes: *"my validation loop logs every step for post-hoc human review; I haven't built synchronous approval gates that pause an agent mid-run."*

This is **v2**, a rebuild from Module 0. v1 is frozen outside this repository, unpublished, as a reference: consult it, don't copy it wholesale, and never build in it. Its `README.md` §"Known flaws in this build" is the list v2 exists to avoid.

## Authoritative documents

- [COURSE-PLAN.md](COURSE-PLAN.md): the plan, including the v2 build rules (§4) and the per-module carry-forward from v1 (§5). Read it before doing anything.
- [docs/threat-model.md](docs/threat-model.md): the twelve threats and their end states. Every module points back at it.
- The original brief, kept out of version control on purpose: it holds personal context and names prior projects. Never link to it from a public file (README, plan, docs, modules); restate what's needed instead.
- Where the brief, v1 and the knowledge base live on the author's machine is in a gitignored file, imported here when it exists: @_private.md

## Decisions — settled, do not relitigate

COURSE-PLAN.md §7. In short: new course, SOC containment agent, LangGraph + `create_agent`, Gemini behind a one-function swap, a working token broker, everything mocked, English, module by module with a review stop after each. On 2026-09-24 it was decided to rebuild from Module 0 rather than repair v1.

## Knowledge base to draw on

Compiled notes in a private knowledge base, outside this repository. Cite them rather than re-researching; public files cite the original sources instead:

- `owasp-agentic-top-10-2026.md`: the ASI list, with the 2025→2026 LLM renumbering table
- `owasp-llm-top-10-2026.md`: the model-as-component boundary
- `agent-identity-access-model.md`, `okta-ai-agent-identity.md`, `ping-identity-agentic-enterprise.md`: identity (Module 5)
- `mcp-tunnels-agent-credentials.md`: keeping credentials out of the model's context

## Conventions

The global `~/.claude/CLAUDE.md` applies. The two that bite most often here:

- **Markdown prose is never hard-wrapped.** The 60-character limit is for code only.
- Files and folders prefixed with `_` are transcripts or other sensitive content. The `.gitignore` excludes them and exempts `__init__.py`/`__main__.py` by name. Never use `!__*`, which re-includes `__pycache__/`.

Course-specific:

- Each `modules/NN-*/README.md` stands on its own: **concept → build → attack it → checkpoint**.
- Every control gets a red-team script that lands against the previous tag and bounces off the current one, and reports what it actually observed.
- **Build, review, fix, then commit and tag.** Never tag before the review stop.
- **Tags are snapshots, never maintained branches.** They are not rewritten or re-pointed. Cross-cutting work lands on `main`.
- Run pip as `.venv\Scripts\python -m pip`, never a bare `pip`.

## State of play

**2026-09-24.** The repository was initialised. Module 0 was built: `docs/threat-model.md` (v2: four adversaries; Boundaries A–G; twelve threats, of which THREAT-9 to THREAT-12 are new; an end state per threat), `modules/00-threat-model/README.md`, and `COURSE-PLAN.md` v2. During review, personal context moved out of the repo files and into the brief, which is not under version control; the "for vs by" wording was reframed, and the Mermaid diagrams were adjusted.

**2026-09-27.** Module 0 committed on `main` and **not tagged**: the review is unfinished. Carlos has read up to §3 of the threat model; the threat catalog (§4 onward) is still unread. Next session: finish that review and apply fixes, and only then tag `m00-threat-model` and start Module 1.

One tool-surface change was made in Module 0 and still needs Carlos's confirmation at review: `notify_client(message)` became `notify_client(recipient, message)`, so the Module 6 egress allowlist has something to check.
