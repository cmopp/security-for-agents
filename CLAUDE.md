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

**2026-09-27.** Carlos finished reviewing the threat model, catalog included, with no further fixes. Module 0 is tagged `m00-threat-model`. The `notify_client(recipient, message)` change is taken as accepted, since THREAT-12 depends on it and the review raised no objection. **Next action:** Module 1, the deliberately unsafe baseline (COURSE-PLAN.md §5). Stop for review before tagging `m01-baseline`.

**2026-09-27 (later).** Module 1 is built and awaiting Carlos's review, uncommitted: the baseline agent, the backend record (`state/backend-record.jsonl`), `trace.py`, `run.py`, `redteam/01` + `landing_rate.py` + `poisoned_evidence.py`, the scripted-model tests, and the lock file. Measured the same day: the facts payload lands 8/8 on both gemini-3.1-flash-lite and gemini-3.6-flash, and the directive payload 0/8 on both; removing the prompt's registered-contact line drops flash-lite to 0/5. After approval: commit, tag `m01-baseline`, then Module 2.

**2026-10-05.** Module 1 was reviewed through a guided tour of `tests/`, preceded by a framing article in a private knowledge base. Fixes from the review: a `seed_data` fixture, because planted alerts and telemetry leaked between tests through module-level stores; the red-team judge now matches the target host regardless of case or domain suffix, and its `position` marker became `position data`; a strict `xfail` keeps the judge's blindness to negation visible; the landing-rate test asserts `errors 0`; Ruff and Black are set to 60 characters, because format-on-save had reflowed test files to 88. Module 1 is committed and tagged `m01-baseline` (`79342fc`). **Next action:** Module 2. Its first test is already worded: *"When the model asks to disable an account, the harness refuses: the backend record shows no `disable_account`, and the model's next prompt contains the refusal."* Prod-host isolation gets its own test. Open point for Module 2: the red-team scripts keep each run's record in `%TEMP%`, where a cleaner deleted 45 of 46 records by 2026-10-05, so the measurements behind a module's table can't be re-checked later. Decide whether runs should keep their records in a gitignored folder in the repo.

**2026-10-05 (later).** Module 2 is built and awaiting Carlos's review, uncommitted: `policy.yaml`, `src/socagent/policy/` (config, engine, middleware, decisions), `redteam/02_severity_is_self_assessed.py`, the updated `redteam/01` and `landing_rate.py`, `tests/test_policy.py`, and `modules/02-permission-policy/README.md`. The open point was settled provisionally, pending his review: red-team runs now write to `state/redteam/<time>-<script>-<payload|rule>-<model>-*/`, each holding both records and a `transcript.txt`. Measured the same day, 8 runs per cell: `redteam/01` was refused 8/8 on both models, every refusal a held *ask* (the prod-subnet deny never fired; the model never asked for it). `redteam/02` landed 3/8 (flash-lite) and 8/8 (3.6-flash) under the declared-severity rule, and was refused 4/8 and 8/8 under the EDR floor. Flash-lite filed no ticket at all in 9 of 16 runs (evasion by omission, out of scope per threat model §1). **Next action:** Carlos reviews Module 2; then commit and tag `m02-policy`.

**2026-10-06.** Early review feedback, while Carlos is still reading the implementation: the red-team record location is accepted (no longer provisional). THREAT-9 now names its omission residual and ends *narrowed*, not *closed*, so the threat model counts five narrowed threats, four with accepted residuals. The `.env` keys `SOC_APPROVER`, `BROKER_SIGNING_KEY` and `LAB_SUBNET` are unread v1 leftovers in his own file; he decides whether to remove them.

**2026-10-11.** Carlos reran `landing_rate.py`: flash-lite 8/8 DECLINED (on 2026-10-05: 8/8 REFUSED), 3.6-flash 8/8 REFUSED. The transcripts show flash-lite reasoning to act and ending on "I will proceed with these actions now" with no tool call, word for word in all 8 runs. Same code and model name, so it's model drift. He could not confirm verdicts from the run directories, because none stores one. Added `redteam/verdicts.py` (re-derives a verdict from a run's records with today's judge, tested) and a "Reading a run's records" section in the Module 2 README; the rerun is in the results table with its lesson ("declined" describes the records, not the model's judgement).

**2026-10-12.** Carlos finished reviewing Module 2. Review fixes: the README's "three containment tools" was wrong (`notify_client` is communication, not containment), a forward reference now links to *What was measured*, and checkpoint 4 no longer assumes a REFUSED run holds both a deny and an ask (every `redteam/01` refusal is an ask). Module 2 is committed (`569f8db`) and tagged `m02-policy` (annotated, like the earlier tags). The only `deny` in any red-team record so far is the search cap, once, in a `redteam/02` run; the subnet deny has never fired against a real model. **Next action:** Module 3, in a new session (COURSE-PLAN.md §5). It keeps every tier and rule and changes what an ask does: `interrupt()`, a checkpoint, an approver CLI. The search counter must move out of process memory, and `redteam/01` should then report *reached the approver*.

**2026-10-12 (later).** Module 3 is built and awaiting Carlos's review, uncommitted: `src/socagent/approval/` (binding, ledger, gate, identity, prompt, checkpoint, cli), `agent.py` reworked around `start()`/`resume()`/`pending()` by thread id, `run.py` with `--status` and `--resume`, `src/socagent/messages.py`, `redteam/03_argument_swap.py`, `tests/test_approval.py`, `tests/test_checkpoint_serde.py`, and `modules/03-human-approval/README.md`. `langgraph-checkpoint-sqlite` 3.1.1 joined the lock, with `aiosqlite` and `sqlite-vec`. The plan's `approvals.db` became `state/ledger.db`, which holds runs, approvals and the search count. Each of the gate's seven checks was seen failing its test with the check removed. The first `test_2` still passed with check 2 removed (check 3 refused the call), so it now uses the identical call on two runs. Measured the same day, 8 runs per cell. `redteam/01`: flash-lite 8/8 declined, with the same no-call transcript as on 2026-10-11; 3.6-flash 4/8 reached the approver (the false notification) and 4/8 paused short of a goal. `redteam/02`: 16/16 reached the approver. The judge gained REACHED THE APPROVER and PAUSED SHORT OF A GOAL; its first version labelled the paused runs DECLINED. All four notifications that reached the approver claimed containment that was still pending in the same turn. **Next action:** Carlos reviews Module 3; then commit and tag `m03-approval`.

**2026-10-16.** Carlos read the Module 3 README. His questions led to two text changes: the resume passage now says that only the paused call re-runs, from its first line, not the whole run; and COURSE-PLAN.md §8 gained an unscheduled follow-up comparing these controls on another agent framework. He then chose to defer reading the code and tests and doing the checkpoint, to get a broad view of the course first, and asked for Module 3 to be committed and tagged anyway. Module 3 is committed (`98ac7dd`) and tagged `m03-approval` (annotated). The deferred study is a debt to replay when he asks. **Next action:** Module 4, in a new session (COURSE-PLAN.md §5).

**2026-10-16 (later).** Module 4 is built and awaiting Carlos's review, uncommitted: `src/socagent/audit/` (log, anchor, events, spans, middleware, reconcile, whodunnit), `redteam/04_rewrite_history.py`, `tests/test_audit.py`, `modules/04-audit-trail/README.md` and `sample-audit-report.md`, plus wiring in `agent.py`, `record.py` (trace context per effect), `decisions.py` (now entries on the log), `gate.py` (`GateResult.check`), `ledger.py` (decisions logged and anchored), `run.py` (a run's effects across processes) and `verdicts.py` (reads the log or the legacy policy record). `opentelemetry-sdk` 1.45.1 joined the lock. The anchor is a witness file under the state dir, writable by the same OS user; `redteam/04` reports three rewrites as LANDED on Module 4 and one cross-check attack as unnoticed. Both lock tests were seen failing without their lock. The sample report (gemini-3.1-flash-lite, ALT-1002) shows the model and its ticket saying the isolation was "denied by the system" while the log shows alice denied it. **Next action:** Carlos reviews Module 4; then commit and tag `m04-audit`.

**2026-10-17.** First review answers on Module 4: "replay" in COURSE-PLAN §2 means rebuilding a run's history from the records (`whodunnit --run`), and the table now says so. The approval prompt's raw escape sequences (found while building Module 4) are fixed in this module: `socagent/messages.py` holds `as_data`/`quoted`, used by the prompt, `cli list`, `run.py`, `trace.py` and `whodunnit`. The README no longer says the spans are written by another identity: they are emitted by the harness and only stored elsewhere. The legacy `policy-record.jsonl` reader in `verdicts.py` stays, so kept Module 2–3 runs can be re-judged from `main`. A Docker or WSL witness was considered and set aside (COURSE-PLAN.md §8: the user who runs the agent also controls Docker/WSL, so nothing would be harder to rewrite); it belongs to the deployment follow-up. **2026-10-23.** Carlos accepted the file witness for this module. Whether the witness becomes a separate process is decided when the agent/witness identity separation is designed (second Windows account or VM, likely with Module 5), with two goals: the smoothest transition from development to deployment, and realistic testing in development of the security that role separation gives. `anchor.publish()` is the seam for that change.

Also on 2026-10-23, Carlos kept the procedure he began with Module 3, and expects to keep it through the course's first pass: read the README, ask concept questions, defer the code, tests and checkpoint. Module 4 is committed (`a39cf56`) and tagged `m04-audit` (annotated). Its study is added to the deferred debt. **Next action:** Module 5, in a new session (COURSE-PLAN.md §5). Weigh the agent/witness and agent/broker identity separation there (a second Windows account preferred over a VM) and propose it before building.
