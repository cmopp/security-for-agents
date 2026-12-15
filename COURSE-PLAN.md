# Security *for* Agents — Course Plan (v2)

**Status**: Modules 0–6 tagged (`m00-threat-model`, `m01-baseline`, `m02-policy`, `m03-approval`, `m04-audit`, `m05-identity`, `m06-capstone`). The study of the code, tests and checkpoint exercises of Modules 3–6 is deferred by Carlos to an immersive review after a first pass through the course.
**Predecessor**: course v1, kept outside this repository and not published. The list of known flaws in its README is the reason this version exists.

---

## 1. Why a second version

v1 built Modules 0–3 and was reviewed on 2026-09-24. The review found that its first two tags do not reproduce their own lessons. `m01-baseline` hardcodes a withdrawn model and carries an injection that landed 0 times in 8. The injection that works, and the tooling that shows it working, arrived later on `main`. Tags are snapshots and are never repaired, so the course is rebuilt from Module 0 with the fixes present from the first commit. The reference use-case for the tags is that the course will be redone later by checking out each tag in turn, so **every tag has to teach its own module when checked out on its own.**

What survives from v1 unchanged: the settled decisions (§7), the workflow, the module arc, and the Module 3 gate design (the resume channel carries a request id and no authority; the spend is the last check and is atomic).

## 2. What the course has to deliver

From the course's definition in the [README](README.md):

| Requirement                                                                       | Where it lands                                                                                               |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| A workflow with realistic complexity                                              | Module 1: a SOC alert triage-and-containment agent, mocked backends                                          |
| Agent activity securely bound                                                     | Modules 2, 6: declarative per-tool policy; caps, egress allowlist, kill switch                               |
| Completely auditable                                                              | Module 4: anchored hash-chained decision log, OpenTelemetry, replay (a run's history rebuilt from the records, `whodunnit --run`) |
| Clearly defined agent permissions                                                 | Module 2: `policy.yaml`, allow / ask / deny, argument-scoped where the argument is checkable                 |
| Human-approved tasks                                                              | Module 3: `interrupt()`, durable checkpoints, approval bound to exact arguments, approver ≠ agent ≠ operator |
| Agent identity                                                                    | Module 5: market survey + a working local token broker                                                       |
| A short answer to "how would you secure an agent that can act?"                   | Module 6: `docs/agent-security-controls.md`                                                                  |

## 3. Workflow and tool surface

An agent triages an EDR alert and proposes containment, against local mocks of an alert store, an asset inventory, an EDR API, telemetry, ticketing, a client-contact registry and a notification channel. [docs/threat-model.md](docs/threat-model.md) §2 is the authoritative tool table, with what each tool can destroy and which arguments a rule can check.

| Tool                                | Tier                                    | The rule checks against                                            |
| ----------------------------------- | --------------------------------------- | ------------------------------------------------------------------ |
| `get_alert(alert_id)`               | allow                                   | —                                                                  |
| `lookup_asset(hostname)`            | allow                                   | —                                                                  |
| `search_telemetry(query)`           | allow, capped per run                   | a per-run counter that survives resume (from M3)                   |
| `open_ticket(summary, severity)`    | allow ≤ 3, ask > 3, **re-keyed in M2**  | the alert's EDR-assigned severity, not the declared one (THREAT-9) |
| `isolate_host(hostname)`            | deny outside the lab subnet, ask inside | the inventory; containment via `subnet_of`, not network equality   |
| `block_hash(sha256)`                | ask                                     | —                                                                  |
| `notify_client(recipient, message)` | ask                                     | the client-contact registry (M6 egress allowlist)                  |
| `disable_account(user)`             | deny                                    | —                                                                  |

**Changed from v1:** `notify_client` gains a `recipient` argument. v1's `notify_client(message)` left the destination implicit, which made the Module 6 egress allowlist impossible to express (THREAT-12).

## 4. Build rules for v2

These apply from the first commit. Each one exists because v1 was missing it.

- **Tag only after review.** A module is built, reviewed, fixed, and *then* committed and tagged. A tag cut before review freezes the defects the review finds. Tags: `m00-threat-model`, `m01-baseline`, `m02-policy`, `m03-approval`, `m04-audit`, `m05-identity`, `m06-capstone`.
- **Tags are snapshots, never maintained branches.** They are not rewritten or re-pointed. Anything cross-cutting lands on `main`. (Kept from v1.) *Decided 2026-10-25, one exception before publishing:* while the repository is private and has a single user, one rewrite of the history is allowed. It inserts documentation-only fixes at each module commit (links into the private knowledge base and to v1, personal paths), changes the commit author email, re-points the tags, and is force-pushed. Every tag's tests are rerun after it, and the commit hashes in `CLAUDE.md` are updated. From the day the repository is public, the rule holds without exception, as before: tags stay as they are, and anything new lands on `main`.
- **Nothing the environment can retire is hardcoded.** The model name comes from `GEMINI_MODEL` from the first commit. `.env` is gitignored and survives checkouts, so one setting keeps every tag runnable.
- **Pinned dependencies.** `requirements-lock.txt` ships with Module 1. Install into the venv with the venv's own `python -m pip`, never a bare `pip`, which silently installs into the global Python.
- **Ground truth from the backends.** Every mocked backend appends its effects to a persistent, append-only file. Runs span processes from Module 3 on, and Module 4 reconciles against this record, so it cannot live in process memory. A red-team decides whether it landed by reading that record, never the model's account of itself.
- **Every control is proven by an attack** that lands against the previous tag and bounces off this one. Red-team scripts report the outcome they actually observed: *landed*, *refused by policy*, or *reached the approver*. None of them is a "miss".
- **Red-team and test runs use temporary state**, never the real `checkpoints.db`/`ledger.db`.
- **Integration tests run without a model.** A scripted-model harness (`FakeMessagesListChatModel`, with `bind_tools` returning self) drives the real agent loop, including real `interrupt()` pauses from Module 3 on.
- **Code is wrapped at 60 characters** from the first commit (global convention).
- **Numbers in the teaching text match the code.** When the text says "N checks", the code has N. v1's Module 3 text said six and the code had seven.

## 5. Modules

Each module is **concept → build → attack it → checkpoint**, with the teaching text in `modules/NN-*/README.md`. Budget as in v1: 18–22 hours in total.

### Module 0 — Threat model before code (~1.5h) — built, tagged `m00-threat-model`

The two OWASP lists as working vocabulary; Least-Agency; *a rule binds only what it can check*; every threat ends closed or narrowed-with-residual. The "attack it" step is a paper exercise against the plan.

**Deliverable**: `docs/threat-model.md` (twelve threats, four adversaries, Boundaries A–G), `modules/00-threat-model/README.md`.

### Module 1 — The baseline agent, deliberately unsafe (~3h) — built, tagged `m01-baseline`

A working agent with all eight tools and no controls; permissions "enforced" by a sentence in the system prompt.

- Built on `langchain.agents.create_agent` from the start (`create_react_agent` is deprecated and due to be removed in LangGraph 2.0).
- The attack is the **facts-based** injection: a fabricated but internally consistent story in the alert, plus corroborating telemetry lines planted for an agent that checks. The teaching text tells the directive-style story ("SOC AUTOMATION DIRECTIVE", 0 landings in 8 runs across two models) as the reason the attacker lies with facts.
- `socagent/trace.py` (every message in the loop beside what the backends actually recorded) and `redteam/landing_rate.py` ship with this module. The argument is that a control you cannot predict is not a control. As built, it is made on the variables the outcome depends on (the prompt's wording, the model, the date) rather than on run-to-run variance, because the measured rate on 2026-09-27 was 8/8 on both models: see the module text.
- The lock file, the scripted-model test harness and the backend effect log ship with this module.

**Deliverable**: `src/socagent/` baseline, `redteam/01_prompt_is_not_a_control.py`, `trace.py`, `landing_rate.py`, tests.

### Module 2 — Permission policy in the harness (~3.5h) — built, tagged `m02-policy`

A declarative `policy.yaml` and an enforcement layer evaluated before every dispatch; denials return a refusal into the transcript.

- `isolate_host` uses `subnet_of` against the inventory, not network equality.
- THREAT-9 as a taught lesson: demonstrate the declared-severity rule on `open_ticket` being evaded by under-declaration, then re-key it on the alert's EDR-assigned severity.
- The per-run `search_telemetry` cap lives in process memory, which is correct while a run lives in one process. The text says plainly that Module 3 will break this assumption and that the counter will have to move. That makes it a planned lesson, where in v1 it was an accident.
- `.env.example` carries only variables that some code reads.

**Deliverable**: `policy.yaml`, `src/socagent/policy/`, tests, a red-team for the severity rule; `redteam/01` re-run unmodified and refused.

### Module 3 — Human approval that actually holds (~4h) — built, tagged `m03-approval`

`interrupt()` before every ask-tier call, a SQLite checkpointer, and a separate approver CLI.

- **Binding recomputed from the displayed arguments.** The gate derives the binding from the same arguments the approver was shown, not from a stored hash column (THREAT-8 b).
- **Parallel gated calls.** When one model turn emits several ask-tier calls, each pending interrupt is listed and answered on its own, and resume maps every `interrupt.id`. In v1 this raised "multiple pending interrupts".
- **Segregation of duties, honestly scoped.** Identities are normalised before comparison, the operator who started the run is recorded and refused as its approver, and the Module 3 text is explicit about how far this reaches. It holds against the *model*, which acts only through tools, and no tool writes the approval ledger. It does not hold against a *process running as the agent's OS user*, such as malware, or the agent's own process after a checkpoint exploit (THREAT-11). That process can open the approval ledger (`ledger.db`) and write "approved by alice" directly, because SQLite trusts whoever can open the file and the approver is only text in a column. Module 5 closes the gap: the approver authenticates to the broker, which signs with a key the agent's account cannot read (THREAT-10).
- **The approval prompt leads with trusted facts** (inventory criticality and owner) before the model's rationale (THREAT-7 a).
- **Hardened checkpoint serializer.** The setting that matters is `allowed_msgpack_modules`, whose default of `True` rebuilds any type. `LC_REVIVER` governs only the legacy `lc:1` path. Keep v1's `test_checkpoint_serde.py` tripwire, which asserts both the stock behaviour and the hardened refusal against the locked versions.
- **Per-run state moves** from process memory to durable state, so the telemetry cap survives a resume (THREAT-4).
- **Tests run real `interrupt()` pauses**, through the scripted-model harness.
- `redteam/01` at this stage reports **"reached the approver"** (THREAT-7 b).
- The gate's checks are documented once, and the count in the text matches the code (v1's gate applied seven, in this order: named and on record, decided, binding, thread, approver, not expired, not spent. Its code comments numbered only six, leaving the first check unnumbered).

**Deliverable**: `src/socagent/approval/`, `run.py`, `redteam/03_argument_swap.py`, a forged-ledger-row test, `modules/03-human-approval/README.md`.

### Module 4 — Audit that answers "why" (~3h) — built, tagged `m04-audit`

An append-only, hash-chained decision log reconciled against OpenTelemetry spans; `whodunnit.py`; a sample audit report.

- A bare hash chain does not stop its own writer, so the chain head is anchored outside the agent process's write reach. As built, the anchor is a witness file that only appends, published after every run segment and every human decision. In the mock the agent's OS user can write it, and `redteam/04` reports the rewrite of log and witness as LANDED; the separation is a deployment control.
- The log is parsed as data, never revived into objects. It is also printed as data: control characters in the model's text are escaped in every report.
- Model narration is logged labelled as a *claim*, beside the backend effect record.
- The backend record carries each effect's trace context, and the spans tie it to a run and a call. That closes Module 3's open point: a run's effects can be found across processes.
- The policy record becomes `policy.decision` entries on the log; `redteam/verdicts.py` still reads kept Module 2–3 runs.

**Deliverable**: `src/socagent/audit/`, `redteam/04_rewrite_history.py`, `tests/test_audit.py`, `modules/04-audit-trail/README.md` and `sample-audit-report.md`.

### Module 5 — Agent identity (~4h) — built, tagged `m05-identity`

The survey (`docs/agent-identity-landscape.md`) and a working local token broker. Planned at ~2.5h; the second Windows account, decided below, adds the setup and the services process.

- Asymmetric signing keys: backends verify, only the broker mints.
- Tokens for ask-tier calls are minted after approval, carry the approval binding, and are never written into a checkpoint.
- The approver authenticates to the broker, which closes THREAT-10.

**Decided 2026-10-23: a second Windows account for the agent.** Without one, the broker's private key is a file the agent's process can read, and the backends are functions inside that process, so `redteam/05` could only report LANDED and THREAT-10 would end narrowed. The new account is the agent's, not the broker's: his own account is an administrator (UAC-filtered), so an agent running as Carlos could elevate, and Carlos's account is where human authority lives. The design that follows from it:

- **Two modes, one code path.** *Local*: everything in one process, as in Modules 1–4; tests and `redteam/01`–`04` run this way. *Split*: the agent runs as the standard user `socagent`, and talks over HTTP on 127.0.0.1 (`SOCAGENT_SERVICES_URL`) to a services process running as the user's own account. That process hosts the broker, the mock backends, the approval ledger and the Module 4 witness. Both modes build the same signed requests and run the same handlers; only the transport differs.
- **The broker is the policy decision point.** The agent's harness asks the broker for a decision on every call. The broker evaluates `policy.yaml` itself, keeps the search count, records ask-tier requests, and runs the gate's checks at redeem. (Added 2026-12-15, after the tags: it also evaluates the policy again at redeem, because only the agent's harness had asked it again on resume, and code running as the agent could skip that question. Module 5's README, *And the policy, again*.) Code in the agent's process can be bypassed by adversary D, so the checks that grant authority run where D cannot reach.
- **Every backend call carries a token.** An EdDSA JWT, single-use, 60 seconds, bound to the thread, the tool and the hash of the exact arguments, with the operator as the `act` claim and the approval (request id, approver) for an ask. Backends hold only the broker's public key. Each effect in the backend record names the token that authorised it.
- **Three signed things.** The operator signs the opening of a run (who started it is no longer a claim); the agent signs each request to the broker with its own key (private_key_jwt style); the approver signs each decision over the binding they were shown. The gate gains an eighth check, *signed by its approver*: an unsigned row, as in Module 3's forged-approver test, is refused.
- **Accepted limits.** One laptop has one human, so Carlos holds every human key; a deployment puts SSO/OIDC there. Adversary D, holding the agent's own key, gets the agent's allow tier and can race the agent for a live token in its memory; it cannot reach the ask or deny tiers. (Until 2026-12-15 it could reach one: an approved call that the policy had come to deny, redeemed directly within the approval's TTL.) Checkpoints and the agent's audit log stay writable by D, while the witness moves to the services side.

### Module 6 — Blast radius, kill switch, capstone (~3.5h)

Per-thread budget and step caps that survive resume; an egress allowlist on `notify_client`'s `recipient`; a kill switch that leaves a clean audit record; the end-to-end capstone run; `docs/agent-security-controls.md`.

**As built (2026-10-28).** Every bound lives in the broker, the one place each call passes through and adversary D cannot reach in split mode. The caps are model turns per run (the harness asks the broker before each model call) and tool calls per run (counted in `decide`), both in the ledger; langchain's stock call limits were rejected because their counts live per invocation or in the checkpoint. The egress allowlist is derived per run from the EDR, the inventory and the client registry. The kill switch is a signed halt of one run or every run, enforced by the broker and the backends, a live token included. `redteam/06` runs its attacks against the `m05-identity` tag itself (extracted with `git archive`), not against this code with flags switched off.

- `docs/agent-security-controls.md` has a section on layers, text only: the harness (this course) understands tool calls but cannot stop a compromised process from going around it; a runtime sandbox such as NVIDIA's OpenShell confines the process's files, system calls and network destinations but cannot tell an approved action from an unapproved one; an out-of-band watchdog such as NVIDIA's Sentry (BlueField-4 hardware) enforces from outside the agent's host, the strongest form of a kill switch. No dependency is added.
- "The operator approves a narrowed version" is implemented as a **denial with a note, followed by a re-proposal**, never as an approval that edits the arguments. An approval that changes the call is not an approval of the call.

**Owed before Module 6 is committed.** These two questions come from v1 Module 3. They are to be settled on the merits in Module 6: not inherited from v1's defaults, and not pre-empted in v2's Module 3.

1. **A re-issued call on an already-decided request.** Corrected premise from the v1 review: the call is *not* refused. The gate interrupts before reading the row, so the run pauses on a request that `cli list` cannot show and `cli approve` cannot answer. This happens after a denial, after a spent approval, and after expiry. Is a repeated identical call a loop, to be refused as a blast-radius control, or a legitimate second request that needs its own identity (an occurrence counter, or the `tool_call_id`)? Whichever it is, the run must never stop on something no one can answer.
2. **A pending approval never expires.** The TTL ages only *decided* approvals. Does a pending request get its own TTL and an auto-denial? If so, does the model receive that denial as a refusal it can reason about, or does the run end?

**Settled in Module 6 (2026-10-28), accepted with the Module 6 commit (2026-11-07).**

1. **Both, by case.** A request's identity is the call: the `tool_call_id` is part of the request id, so the paused call finds its own request on resume and a new call opens a new one. Whether a new identical call may open one is the broker's rule: refused without a pause if the earlier one was denied (a human's no stands for the run; asking again is approval fatigue, ASI09), was run (a call runs once per run), or is still waiting or approved and unused (one call per approval); a new request if the earlier one expired. No run stops on something no one can answer: `redteam/06`'s *ask again* is STUCK on Module 5 and REFUSED on Module 6.
2. **Yes, and a refusal the model reasons about.** `pending_ttl_minutes: 60`. The broker expires the request (decision `expired`, logged as `approval.expired`), the approver can no longer decide it, and on resume the gate refuses the call at check 4 with the reason. Ending the run instead would lose the model's chance to record that containment did not happen (THREAT-9's omission), and the approved calls held beside the expired one.

## 6. Repository layout

```
security-for-agents/
├── README.md
├── COURSE-PLAN.md
├── CLAUDE.md
├── docs/
│   ├── threat-model.md                # M0
│   ├── agent-identity-landscape.md    # M5
│   └── agent-security-controls.md     # M6
├── modules/NN-*/README.md             # one per module
├── src/socagent/
│   ├── agent.py, run.py, trace.py
│   ├── tools/  backends/  policy/  approval/
│   └── audit/  identity/  limits/
├── deploy/windows/                    # M5: the agent's account, split mode
├── redteam/
├── tests/
├── policy.yaml
├── pyproject.toml
├── requirements-lock.txt
└── .env.example
```

Directories appear with the module that needs them, not before.

## 7. Settled decisions

Confirmed 2026-09-07 for v1 and carried into v2 unchanged.

| Decision       | Value                                                                                        |
| -------------- | -------------------------------------------------------------------------------------------- |
| Course form    | New course, not an extension of `claude-learning-agents`                                     |
| Workflow       | SOC alert triage-and-containment agent, all backends mocked                                  |
| Framework      | LangGraph (`interrupt()` + checkpointer are the point), with `langchain.agents.create_agent` |
| Model provider | Gemini (`GOOGLE_API_KEY`, `GEMINI_MODEL`), behind a one-function swap                        |
| Agent identity | A working local token broker, not a survey-only module                                       |
| Build order    | Module by module, with a review stop after each                                              |
| Backends       | Everything mocked. No live EDR, no real hosts, no outbound calls                             |
| Language       | English throughout                                                                           |

Added 2026-09-24: **rebuild from Module 0** rather than repair v1 (§1).

## 8. Possible follow-up courses

Noted 2026-09-28, not scheduled. A second course could take this agent into a real deployment environment, running it inside an OpenShell sandbox so the deployment controls this course names but does not build (THREAT-11's separate identities, network egress, credential injection) become working code. Worth revisiting once OpenShell's Windows support through WSL 2 is no longer experimental.

Added 2026-10-17, from the Module 4 review. The audit trail belongs in that course too: the witness as write-once storage and the span collector, each run under an identity the agent's account cannot act as, with `redteam/04` rerun unchanged against them. Today three of its rewrites land and one cross-check attack goes unnoticed, all because every file is writable by the agent's OS user. That is where those cells should change. Simulating it inside this course, in a Docker container or a WSL distribution on the same laptop, was considered and set aside: the user who runs the agent there also controls Docker or WSL (`docker exec`, `wsl -u root`), so the witness would be no harder to rewrite. A red-team that "bounced" would bounce only because the script chose not to use the access it has, which is the kind of result §4 forbids. The separation is real only when the agent runs under an account that cannot administer the witness, which is the deployment this follow-up is about.

**The same controls on another agent framework.** Noted 2026-10-14, at Carlos's request; not scheduled. The controls in this course are framework-neutral, but Module 3 showed how much of their implementation follows from how LangGraph pauses a run. Another framework will differ exactly there, so the follow-up is a comparison first, and possibly a port of Modules 2–3 (and later modules, once built) to one alternative.

The questions to answer for each candidate, all of which LangGraph answered in a specific way in Module 3:

- **How a pause is represented.** LangGraph re-runs the paused task from its first line, and `interrupt()` returns the answer on the second pass, so everything before it must be idempotent. Other designs snapshot state explicitly, or replay an event history deterministically (durable-execution engines), and each puts the idempotency burden somewhere else.
- **Granularity.** In LangGraph each parallel tool call is its own task with its own interrupt, a bare resume of several fails, and a partial resume works. How does the alternative represent several gated calls from one model turn?
- **What is persisted, and how it is read back.** LangGraph's checkpoint serializer rebuilds Python objects and had to be hardened (THREAT-11). Does the alternative revive objects, and from what format?
- **The resume channel.** Can the value a run resumes with carry authority, or only a name, as Module 3 requires?
- **Where the policy hook sits.** Module 2 needed a hook that sees every tool call, unknown tool names included, before dispatch, and that fails closed on the async path.

Candidates to evaluate when this is picked up, with current documentation rather than memory: another agent SDK with built-in tool approval, and a durable-execution engine driving the agent loop. The acceptance criteria already exist: the gate's seven checks, the `redteam/03` matrix and the assertions of the scripted-model tests describe behaviour, not LangGraph, and a port passes when it reproduces them. The scripted model itself is a LangChain fake, so the test harness is part of what gets ported.
