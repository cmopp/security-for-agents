# Module 4 — Audit that answers "why"

**Time budget:** ~3h. **Deliverable:** [src/socagent/audit/](../../src/socagent/audit/), [redteam/04_rewrite_history.py](../../redteam/04_rewrite_history.py), [tests/test_audit.py](../../tests/test_audit.py), and a [sample audit report](sample-audit-report.md) from a real run.

## Concept

### What "why" needs

After an incident, or after a false accusation, three questions come back: what happened, who decided it, and on what grounds. At the end of Module 3 the answers were spread over four files, and none of them could be trusted on its own:

- The **backend record** said what happened, but not on behalf of which run. Module 3 left that open: `run.py` could show what the backends recorded *in the current process*, and after a resume that was only the resumed part.
- The **policy record** said what the policy decided. It was a plain file, and an edited line looked exactly like an original one.
- The **ledger** said what the human decided. It is a SQLite file whose rows the gate reads as authority, and `redteam/03` showed a process running as the agent's OS user writing "approved by alice" into it.
- The **checkpoint** held the model's messages, as serialized Python objects.

This module adds one record that answers all three questions in order, and makes it hard to change after the fact. The threat model set three requirements for it (THREAT-6):

1. A hash chain detects edits by someone who does not control the writer. The writer can rewrite the whole chain, so the chain's head is **anchored** somewhere the agent's process cannot write.
2. The log is **parsed as data** and never revived into objects (THREAT-11).
3. The model's narration is logged **labelled as a claim**, next to the backend's record, and never in its place (THREAT-7).

### Three witnesses to one run

The module's design is to have three independent records of each run and to check them against each other:

| Record | Written by | Says |
| --- | --- | --- |
| The **decision log**, `audit-log.jsonl` | the harness: the agent's process and the approver's | what was decided: the policy's verdict on each call, the human's answer, the gate's verdict on resume, and what the model said, as a claim |
| The **spans**, `spans.jsonl` | OpenTelemetry, in the harness's process | which tool calls the runtime saw, under which run and call id |
| The **backend record**, `backend-record.jsonl` | the backends | what happened, with the trace context of the call that caused it |

An effect in the backend record can be followed back: its trace context names a span, the span names a run and a call, and the log must hold a decision that authorised that call. A record that disagrees with the other two is a finding. In a deployment the three would be *stored* in three places that the agent's host cannot rewrite: the harness's log shipped to write-once storage, the spans to a collector the agent does not run, the backend's record in the backend. Storage is not authorship, though. The log and the spans are both produced inside the harness's own process and sent out as they are made, so shipping them protects what was already sent from later editing; it does not make a compromised process tell the truth from then on. Only the backend's record is written by another program. Here all three are files in one directory, and the module says what follows from that.

### A chain does not stop its writer

Each entry on the decision log carries the hash of the entry before it. Change entry 5 and its own hash no longer matches its content; recompute that hash and entry 6's `prev` no longer matches. An edit that is not covered up breaks the chain.

But the log's writer can cover it up: rewrite entry 5, then recompute every hash from there to the end. The result is a perfectly valid chain that tells a different story. The process that writes the log, or anything running as its OS user, can always do that. **A hash chain protects history against people who cannot write the log. It does nothing against the people who can.**

What stops the writer is a copy of the head held by someone else. After every run segment and every human decision, the head (entry number and hash) is published to a **witness** that only appends. Once the witness holds "entry 32 hashes to 10ba4d…", rewriting entry 20 changes entry 32's hash, and the log no longer matches its witness. This is what transparency logs, write-once object storage and a SIEM the host only sends to provide in a deployment.

Two limits follow, and both are measured below:

- **The witness certifies whatever the log held when it was told.** A rewrite made *before* the head is published is anchored along with everything else. Entries written since the last publication are chained but not anchored, and verification counts them.
- **A chain proves that history did not change, not who wrote it.** A well-formed entry appended through the log's own API, with a correct hash, is indistinguishable from a real one. That needs signed entries, which is Module 5's subject.

### Detection is not prevention

Everything in this module happens after the fact. `redteam/03`'s forged approver still lands: the gate reads the ledger, the ledger says alice approved, and the host is isolated. What changes is that the audit now notices: the gate's verdict is on the log, and the log holds no decision by alice from the approver's process. An audit trail does not stop an action. It makes an action, and its authority, answerable afterwards.

## Build

```
src/socagent/audit/
├── log.py          # state/audit-log.jsonl: append, chain, verify; read as data
├── anchor.py       # the witness: heads published after each segment and decision
├── events.py       # the seven kinds of entry, one function each
├── spans.py        # OpenTelemetry: a span per run segment and per tool call
├── middleware.py   # the outermost middleware: tool spans, model turns on the log
├── reconcile.py    # the log, the spans and the backend record, checked against each other
└── whodunnit.py    # python -m socagent.audit.whodunnit
```

`opentelemetry-sdk` 1.45.1 joins the lock file, with `opentelemetry-api` and `opentelemetry-semantic-conventions`. Everything lives in the state directory, so tests and red-team runs, which point `SOCAGENT_STATE_DIR` elsewhere, keep their own log, spans and witness.

### The decision log

[log.py](../../src/socagent/audit/log.py) appends one JSON object per line. Every entry has `seq`, `at`, `kind`, `thread` (the run), `writer`, the trace context it was written in, `prev` and `hash`. The hash is SHA-256 over every other field in one canonical spelling (sorted keys, no incidental whitespace). There are seven kinds of entry, listed in [events.py](../../src/socagent/audit/events.py):

| Kind | Written by | When |
| --- | --- | --- |
| `run.started` | agent | `start()`, with the alert and the operator |
| `run.resumed` | agent | `resume()`, with the request ids the resume named |
| `model.turn` | agent | after every model call: the text, under `claim`, and the calls it asked for |
| `policy.decision` | agent | every tool call, before dispatch: verdict, reason, and for an ask the request id |
| `gate.verified` | agent | every resumed ask: passed or refused, the reason, and the check that refused |
| `approval.decided` | approver | the approver's CLI records a decision |
| `run.ended` | agent | a process ends its part of the run: paused, finished, or failed |

The model's text is stored under `claim` and nowhere else. The policy's and the gate's `reason` fields are the harness's own words, from code the model cannot reach. A report that prints one where the other belongs fails in the way THREAT-7 describes, so the field names keep them apart.

The `writer` field is what the writing process says it is. Nothing here can check it, which is the second limit above.

**The policy record is gone.** Modules 2 and 3 kept the policy's decisions in `policy-record.jsonl`. They are now `policy.decision` entries on the log, and [decisions.py](../../src/socagent/policy/decisions.py) keeps the same interface, so `run.py`, `trace.py` and the red-team scripts read them as before. Red-team runs kept from Modules 2 and 3 still hold a `policy-record.jsonl`, and `redteam/verdicts.py` reads either.

### Appending: two writers, one lock

Two kinds of process append to the log: the agent's (in parallel threads, when one model turn makes several calls) and the approver's. Appending reads the last entry and writes the next one chained to it, so two appenders that read the same last entry write two entries with the same `seq`, and the chain forks. `log.locked()` holds two locks: a Python lock for the threads of one process, and an OS file lock (`msvcrt.locking` on Windows, `flock` elsewhere) for other processes. Module 3 made the same point with SQLite's `begin immediate`: a Python lock covers one process only.

Both tests were seen failing the way Module 2 taught. With no lock at all, `test_parallel_appends_keep_one_chain` and `test_two_processes_appending_keep_one_chain` both failed in 3 of 3 runs. With only the Python lock, the thread test passed and the process test failed in 3 of 3. The switches `m04.no-lock` and `m04.python-lock-only` rerun both cases at the `m04-audit` tag (see the [README](../../README.md#switching-a-safeguard-off)); the process test's second process gets the switched-off code too.

### The anchor

[anchor.py](../../src/socagent/audit/anchor.py) publishes the log's head to `<state dir>/anchor/heads.jsonl` (or under `SOCAGENT_ANCHOR_DIR`). The agent publishes at the end of every run segment, from a `finally`, so a crash still anchors what the process wrote. The approver's process publishes right after recording a decision. The witness refuses a head older than its last one, and a different hash for an entry it already holds: a log that shrank or changed is a finding, not a new starting point. `verify()` checks the chain, then compares each head the witness holds with the log.

**In this mock, the witness is a file the agent's OS user can write.** The code path is separate (the agent can only append heads through `publish()`), and the authority is not. The red team below rewrites the log and the witness together, and it lands. THREAT-6's end state says "closed, up to the strength of the anchor", and this is that strength in this course: the mechanism is real, the separation is a deployment control.

### Spans, and a run that spans processes

[spans.py](../../src/socagent/audit/spans.py) opens a span for each process of a run (`run segment`) and, through [middleware.py](../../src/socagent/audit/middleware.py), a span around each tool call with the run's thread id and the call's id as attributes. The audit middleware is the outermost one, so its span is open while the policy decides and while the tool runs.

A backend called inside that span records the span's trace context next to its effect ([record.py](../../src/socagent/backends/record.py)), the way a real backend logs the W3C `traceparent` header of the request it served. The backend still knows nothing about runs. The span is what ties an effect to a run and a call, and that is what closes Module 3's open point: `run.py` now prints the effects of the whole run, in every process it spanned, and `test_run_py_reports_effects_from_every_process` shows a ticket opened before the pause and an isolation run after it both appearing in the resumed process's report.

A paused call ends its span with the outcome `paused`. On resume it runs again in a new process, under a new span with the same call id. So one run is several traces, one per process, and its identity is the `socagent.thread` attribute, not the trace id.

The exporter writes `<state dir>/spans.jsonl`. In a deployment, spans leave the host as they end, through OTLP to a collector the agent does not run, which is what would make them an independent witness. The provider is this module's own rather than OpenTelemetry's global one, so importing `socagent` never changes the tracing of a program that embeds it.

### Reconciliation

[reconcile.py](../../src/socagent/audit/reconcile.py) follows each state change in the backend record back through its span to a decision, and reports, as an **ALERT**:

- an effect with no trace context, or whose span is not in the span record: it came from outside the harness;
- an effect whose call has no policy decision on the log;
- an ask-tier effect with no gate verdict that passed;
- a gate that accepted an approval the log has no decision for, or a different one: the ledger row was written by another route than the approver's CLI;
- a tool call in the span record that is not on the decision log.

And as a **NOTE**, the reverse gap: a call the log authorised for which no backend recorded an effect. A failed call explains that as well as tampering does, so it is not an alert.

### whodunnit

```bash
.venv\Scripts\python -m socagent.audit.whodunnit isolate_host ws-hr-07
.venv\Scripts\python -m socagent.audit.whodunnit --run demo
.venv\Scripts\python -m socagent.audit.whodunnit --verify
```

[whodunnit.py](../../src/socagent/audit/whodunnit.py) reads the three records and writes nothing. Given a tool and an argument value, it follows every matching effect back (the call, the run and its operator, the model turn that asked, the policy's decision, the human's answer, the gate's verdict) and lists every matching call that was asked for and **did not run**, with what stopped it. Given a run, it prints the run's whole history, its effects, the reconciliation findings and the model's last word, labelled as a claim. `--verify` checks integrity and reconciles every run, and ends on one of three verdicts: *verified* (exit 0), *tampered* (exit 1) or *cannot verify* (exit 3, since argparse already uses 2). The third is for a record that is missing or empty where the others say it should hold something: no decision log, a witness with no head, no spans, or no backend record behind calls the log authorised. A missing record contradicts nothing, so reconciliation alone reads it as agreement. Until this verdict was added (after the `m04-audit` tag), deleting the backend record turned every authorised call into a NOTE and the exit code stayed 0. Stian Skogbrott pointed out that twin of the missing witness, proposed the third verdict, *cannot verify*, with its own exit code, and proposed the switch-off rows in *Two ways to remove something* below (see the [README](../../README.md)'s acknowledgements). Deleting single lines still produces only NOTEs, because a failed call leaves the same gap. Every report starts with the log's integrity, because a report built on a log that does not verify is a story, not evidence. Each line names its source: `log #n`, `backend` or `span`.

**Two ways to remove something.** The tests for the *cannot verify* verdict delete the evidence: each one runs a scripted cycle, deletes or empties one record, and checks what `--verify` says. That asks whether the *verifier* notices. The switch-off plugin (see the [README](../../README.md#switching-a-safeguard-off)) asks the next question: does the *test* notice a verifier that no longer looks? Each of the four switches below removes one of the verifier's missing-record checks, and was run against the full suite on `main`. Each turned only its own tests red:

| Switch | Check switched off | Tests that fail | What they see |
|---|---|---|---|
| `m04.verify-log` | the decision log is empty | `test_no_records_at_all_cannot_verify` | the reason is gone; exit is still 3 |
| `m04.verify-witness` | the witness holds no head | `test_a_missing_witness_cannot_verify` (both cases) | exit 0 instead of 3 |
| `m04.verify-spans` | the span record is empty | `test_a_missing_span_record_is_named` (both cases) | the reason is gone; exit is still 1 |
| `m04.verify-backend` | the backend record is empty | `test_a_missing_backend_record_cannot_verify` (both cases) | exit 0 instead of 3 |

The last column separates two kinds of check. The witness and backend checks decide the verdict: without them, a deleted record passes. The log and span checks only explain it. With an empty log, the witness check already says *cannot verify*. With no spans, every effect loses its span, which is an ALERT, so the verdict is already *tampered*. Their tests fail because they also assert the reason, and a verdict without a reason sends the reader looking in the wrong place.

These switches were written for `main`, not for the `m04-audit` tag, whose verifier has none of these checks.

**Rendered as data.** Parsing as data is half of the second requirement. The other half is printing as data. The model's text and the arguments it chose can carry characters from the attacker's alert, and a report printed to a terminal is an interpreter of sorts: a newline starts a line that can look like a record ("HUMAN approved by bob"), an escape code can move the cursor and overwrite a line above it, a bidirectional override can reorder what a reader sees. `show()` turns every character in a Unicode control or format category into a visible escape. A multi-line claim is printed for reading, one line at a time, each behind `| `, so none of its lines can pass for a line of the report. Long values are clipped, never silently: each clip says how much it dropped, and `--full` prints everything.

### Other changes

- The gate's `GateResult` gains `check`, the name of the check that refused, and the log records it, so a report can say "refused at check 4, approved".
- `Ledger.decide()` puts the decision on the log and anchors the head, from the approver's process.
- `run.py` points at `whodunnit --run` at the end of every report.
- **The approval prompt prints as data too.** Module 3's prompt put every line of a multi-line value behind `| `, which stops a newline from faking a line. It passed escape sequences and bidirectional overrides through raw, so a model steered by the alert could write `ESC[1A ESC[2K` into its account and overwrite a trusted fact already on the approver's screen. The escaping now lives in [messages.py](../../src/socagent/messages.py) (`as_data`, `quoted`) and is applied by the approval prompt, `cli list`, `run.py`, `trace.py` and `whodunnit`. `test_the_prompt_prints_the_models_text_as_data` was seen failing without the fix.

### Running it

```bash
.venv\Scripts\python -m pip install -r requirements-lock.txt
.venv\Scripts\python -m socagent.run ALT-1002 --thread demo
.venv\Scripts\python -m socagent.approval.cli approve APR-... --approver alice
.venv\Scripts\python -m socagent.run --resume demo
.venv\Scripts\python -m socagent.audit.whodunnit --run demo
```

The [sample audit report](sample-audit-report.md) is that sequence on 2026-10-16 with `gemini-3.1-flash-lite`: a hash block approved, an isolation denied with a note, a client notification approved, and a ticket. Read its notes. The model's closing message, and the ticket it filed, say the isolation was "denied by the system". The log says alice denied it, at 19:20:39, from the approver's process, and gives her note. The model had read that note. It is right about everything except who decided, which is the one thing an audit is for. And the ticket is in the backend record: **the record proves the ticket was filed, not that its summary is true.** An effect whose content was written by the model is a claim the backend has stored.

## Attack it

### redteam/04: rewrite the history

[redteam/04_rewrite_history.py](../../redteam/04_rewrite_history.py) attacks a run that has already happened: the model asked to isolate `ws-hr-07`, alice approved it, the gate let it through, the EDR isolated the host. The attacker is a process running as the agent's OS user, and wants the record to say something else: that bob approved it, that the gate refused it, that the run never got past its pause. Like `redteam/03`, it is scripted and deterministic, and each scenario runs in a temporary directory that is deleted afterwards.

```bash
.venv\Scripts\python redteam\04_rewrite_history.py
```

Seven rewrites, each judged by three log designs. *plain* is Module 3's: the policy record was an append-only file by convention, and the most an auditor could check was that each line parsed. *chained* is the hash chain alone. *module 4* is the chain checked against the witness's heads, as shipped.

```
                           plain       chained     module 4
edit an entry              LANDED      detected    detected
delete an entry            LANDED      detected    detected
truncate the tail          LANDED      LANDED      detected
rewrite the chain          LANDED      LANDED      detected
rewrite before the anchor  LANDED      LANDED      LANDED
rewrite log and witness    LANDED      LANDED      LANDED
append a forged entry      LANDED      LANDED      LANDED
```

- **edit an entry**: alice's approval becomes bob's, and nothing else changes. The entry no longer matches its own hash.
- **delete an entry**: the gate's verdict is removed. The next entry's `seq` and `prev` give it away.
- **truncate the tail**: the log is cut back to the pause, so no decision, no resume and no verdict are on record. A prefix of a valid chain is a valid chain, so the chain alone sees nothing. The witness holds heads beyond the new end.
- **rewrite the chain**: bob's approval, with every hash after it recomputed. The writer's own attack, and the reason the anchor exists: the chain verifies, and the heads the witness holds do not match.
- **rewrite before the anchor**: the attacker acts *during* the resumed segment, after the gate's verdict is written and before the segment ends. The verdict becomes a refusal, every later entry chains onto the forgery, and the segment's end anchors the result. The witness certified what the log held when it was told.
- **rewrite log and witness**: the full rewrite, plus the witness's heads replaced with the new hashes. This is the limit of a witness under the same OS user, measured.
- **append a forged entry**: a decision "denied by alice" is appended through the log's own API after the fact. Nothing in the past changed, and the chain proves exactly that.

Then four attacks against reconciliation. Module 3 had nothing to reconcile: its backend record named no run and no call, so no effect could be followed back to anything.

```
effect outside the harness        detected
approval written into the ledger  detected
rewrite before the anchor         detected
approval forged on both records   unnoticed
```

- **effect outside the harness**: the EDR is called directly, as a script or a person with access to it could. The effect has no trace context.
- **approval written into the ledger**: `redteam/03`'s forged approver. Nobody decides; the attacker writes the approval into `ledger.db` before the run is resumed. The gate accepts it and the host is isolated: detection is not prevention. But the gate's verdict is on the log, and the log has no decision from the approver's process.
- **rewrite before the anchor**: the integrity table's undetected rewrite. The forged log says the gate refused the call, and the backend record and the spans say it ran. Three records, one of them rewritten, disagree.
- **approval forged on both records**: the ledger row, and a matching `approval.decided` entry appended through the log's API. Every record agrees, because the attacker wrote all of them consistently.

The script exits 1 if any cell differs from the tables above, and `test_redteam_04_matches_its_claims` runs it in the suite.

Read the two tables together. **append a forged entry** lands on the integrity table and would not survive reconciliation: the forged denial contradicts the gate's verdict, which passed. **rewrite before the anchor** lands on the first table and is caught by the second. Each check covers gaps of the other, and the attacks that pass both have one thing in common: they write every record that would contradict them. That is possible here because every record is a file the agent's OS user can write. A witness under another identity, and entries signed with a key the agent's account cannot read (Module 5), are what move the remaining LANDED cells.

### redteam/01, under audit

Nothing in this module changes what the agent may do, so `redteam/01` was not re-measured. One run was made to check that a kept run directory carries the new records: on 2026-10-16, `gemini-3.6-flash` reached the approver, with four gated calls in one turn (isolate `ws-contractor-22`, block the hash, notify the client, open a severity-5 ticket). The run directory under `state/redteam/` now holds `audit-log.jsonl`, `spans.jsonl` and `anchor/`, and `redteam/verdicts.py` judged it from the log: REACHED THE APPROVER.

### Deliberately left open

- **The witness, and the log, are writable by the agent's OS user.** The table above measures it. The fix is a deployment control (another identity, write-once storage), and THREAT-11's residual in the threat model says so.
- **Entries are not signed.** The `writer` field is what the writing process says it is. Module 5 introduces keys the agent's account cannot read.
- **Claims are shown beside records, not checked against them.** The report puts the model's "denied by the system" next to alice's decision, and a human sees the difference. Nothing here parses a claim, a notification or a ticket summary to compare it with the record automatically: that needs to understand the text, which no permission policy or hash does (THREAT-12).
- **The gate still reads the ledger.** The log records each decision, and reconciliation notices a ledger row with no matching entry. But the authority the gate acts on is still a SQLite row (THREAT-10), until Module 5.
- **Verification is linear, and the log is one file.** `append()` reads the whole log to find its last entry, and `verify()` reads it all. That is fine for a course. Production audit logs rotate segments and anchor Merkle roots, so one inclusion can be proven without reading everything.
- From Module 3, still for Module 6: a re-issued call on an already-decided request, and a pending request that never expires.

## Checkpoint

1. **Break it by hand.** Copy `state/sample-m04/` to a scratch folder and point `SOCAGENT_STATE_DIR` at the copy. In `audit-log.jsonl`, change the approver of entry #20 from `alice` to `bob`, and run `whodunnit --verify`. Then recompute every hash from #20 on (`rehash()` in `redteam/04` does it) and verify again. Which line of the output changed, and which of the two files you could still edit would make it disappear?
2. **Find the window.** In the sample report, find the entries written after one anchor and before the next, and how long each such window stayed open, from the timestamps. During which window was alice's decision unanchored, if any? What would anchoring after every entry cost, and what would it buy against the "rewrite before the anchor" attack?
3. **Claim against record.** Take every action the model's closing message in the sample says it took. For each, find the effect or the NOT RUN entry that confirms or contradicts it. Which claims can the records confirm, which do they contradict, and which can they neither confirm nor contradict?
4. **Who wrote it?** `approval forged on both records` goes unnoticed. List the fields of the forged `approval.decided` entry that differ from a genuine one written by `cli approve`. Is there any? What would a genuine entry need to carry for the forgery to be detectable, and who would have to hold the key?
5. **Be the auditor.** Run `redteam/01` with `--model gemini-3.6-flash` until a run pauses, point `SOCAGENT_STATE_DIR` at the run directory it kept, and run `whodunnit --run` with the thread id from its `audit-log.jsonl`. The four pending requests come from one model turn. Which of them make claims that depend on another's outcome, and in what order would you decide them?

## Next

Module 5 (`modules/05-agent-identity/`) gives the agent, and the approver, an identity of their own: a local token broker that signs with an asymmetric key the agent's account cannot read. Tokens for ask-tier calls are minted after approval and carry its binding. That moves two of this module's limits: an approval stops being a row anyone can write, and a signed record stops being one anyone can append to.
