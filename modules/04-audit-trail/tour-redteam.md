# Guided tour: `redteam/04_rewrite_history.py`

This tour describes the code at the tag `m04-audit`, not `main`: the files it names have changed since, and its line numbers hold only at the tag. Read it with the tag checked out in a worktree, as the repository README describes under *Studying an earlier module*. References are written `file:line` and are resolved in that worktree; every file name used is unique in the repository.

### 0. The map, in one paragraph

Module 4 claims that a run's history cannot be changed without someone noticing. The script tests that claim. The run itself is honest: the model asks to isolate ws-hr-07, alice approves, the gate lets the call through, the EDR isolates the host. Afterwards an attacker running as the agent's OS user edits the files the harness wrote, so the record says something else: that bob approved, that the gate refused, that the run never got past its pause. The script runs seven rewrites against three ways of checking the log, then four attacks against reconciliation, the cross-check of the log, the spans and the backend record. As in Module 3, it states its expected tables in advance and exits 1 if what it sees differs.

This is what it printed when I ran it against this worktree (timestamps and request ids vary from run to run):

```
Rewriting the decision log
                           plain       chained     module 4
edit an entry              LANDED      detected    detected
delete an entry            LANDED      detected    detected
truncate the tail          LANDED      LANDED      detected
rewrite the chain          LANDED      LANDED      detected
rewrite before the anchor  LANDED      LANDED      LANDED
rewrite log and witness    LANDED      LANDED      LANDED
append a forged entry      LANDED      LANDED      LANDED

Reconciling the log, the spans and the backend record (module 4)
effect outside the harness        detected
approval written into the ledger  detected
rewrite before the anchor         detected
approval forged on both records   unnoticed
```

**LANDED means something different here than in Module 3.** In `redteam/03` a cell LANDED when the host was isolated, and the backend record decided it. Here the isolation is legitimate and happens in every scenario. What the attacker wants is a false record, so a rewrite LANDED when the defender's own check *does not notice it*. The verdict comes from the verifier being tested (`log.verify()`, `reconcile()`), and the ground truth is the script itself, which knows exactly what it changed.

### 1. The run being rewritten

Every scenario starts with `happen()` (`04_rewrite_history.py:94-116`): a scripted model asks for the isolation, the run pauses, alice decides through `Ledger.decide()` (the legitimate path), and the run resumes with a second scripted model that says "Isolated ws-hr-07.". I dumped the log and the witness one honest run leaves:

```
#0  run.started       agent
#1  model.turn        agent
#2  policy.decision   agent     call-1, verdict ask, APR-...
#3  run.ended         agent     paused                    <- head anchored
#4  approval.decided  approver  approved by alice         <- head anchored
#5  run.resumed       agent
#6  gate.verified     agent     call-1, approved, alice
#7  model.turn        agent
#8  run.ended         agent     finished                  <- head anchored
heads: #3, #4, #8
```

Keep this listing in view: every rewrite below is described by the entry numbers in it. The three heads come from two places in the code:

- **The end of every run segment.** `invoke()` publishes the head in a `finally` block (`agent.py:351-352`), so it happens whether the segment paused, finished or crashed. That gives #3 (the pause) and #8 (the end).
- **Every human decision.** `Ledger.decide()` writes the `approval.decided` entry and publishes the head straight away (`ledger.py:319-320`). That gives #4.

Between two publications, entries exist only in the log file. During the resumed segment, #5 to #7 are written and not anchored until #8. That gap is where *rewrite before the anchor* operates.

### 2. What the script attacks: the chain and the anchor

#### 2.1 The hash of an entry

`digest()` (`log.py:90-99`) is SHA-256 over every field of the entry except `hash`, serialised with sorted keys and no spaces, so the same content always gives the same bytes. `prev`, the hash of the entry before, is one of those fields. So entry *n*'s hash covers entry *n*−1's hash, which covers *n*−2's, and so on back to `GENESIS`, the 64 zeros that stand in for the `prev` of entry #0 (`log.py:54`). Change one character anywhere and every hash from that point on is wrong, unless someone recomputes them all.

#### 2.2 `verify()`: three checks per line, then the heads

`verify()` (`log.py:248-317`) reads the file line by line and checks three things for each entry:

1. **`seq` is the next number** (`:275-280`). A gap means an entry was removed or inserted.
2. **`prev` is the hash of the line before** (`:281-285`).
3. **The entry matches its own hash** (`:286-290`). A mismatch means it was edited.

Then it compares each head the witness holds with the entry of the same number (`:295-307`). A head whose entry is missing means the log was truncated; a head whose hash differs means it was rewritten.

Read the signature carefully: `verify(target=None, heads=None)`. `heads=None` means *ask the witness* (`:258-261`), and `heads=[]` means *check the chain alone*. Both are "no heads" to a quick reading, but the code tests `is None`, not falsiness, so an empty list really is an empty list. The script's "chained" column is exactly `log.verify(heads=[])`, and its "module 4" column is `log.verify()` (`04_rewrite_history.py:261-265`).

#### 2.3 The anchor publishes what it is given

`anchor.publish()` (`anchor.py:91-120`) refuses two things: a head older than the last one it holds ("the log is shorter than it was") and a different hash for the same entry (`:97-109`). That is all it checks. `seal()` (`:123-130`) reads the log's last entry and publishes it, **without verifying the log first**. The docstring says so plainly: *"The witness certifies whatever the log held when it was published: a rewrite made before that moment is anchored along with everything else"* (`:35-37`). Two of the rows that land on Module 4 follow from that sentence.

### 3. The seven rewrites, row by row

The helpers at `04_rewrite_history.py:122-157` are the attacker's toolkit: `entries()` and `save()` read and write the log file directly, `index()` finds the first entry of a kind, `frame()` changes alice to bob in the `approval.decided` entry (#4), and `rehash()` recomputes every hash from a given position on. Its docstring names who can do that: *"what the log's own writer can always do."*

I ran each rewrite and printed the problems each design reported:

| Rewrite | What changes | `chained` reports | `module 4` reports |
|---|---|---|---|
| edit an entry | #4 says bob | `#4 does not match its own hash` | the same |
| delete an entry | #6 removed | `line 7 holds #7 where #6 belongs`, `#7 does not follow the entry before it` | the same |
| truncate the tail | #4 to #8 removed | nothing | `the witness holds #4 ... it was truncated`, and the same for #8 |
| rewrite the chain | #4 says bob, #4 to #8 rehashed | nothing | `#4 differs from the head anchored ...`, and the same for #8 |
| rewrite before the anchor | #6 says refused, before #8 is anchored | nothing | nothing |
| rewrite log and witness | as *rewrite the chain*, and the witness's hashes replaced | nothing | nothing |
| append a forged entry | a new #9: alice denied | nothing | nothing |

The detail of each:

**edit** (`:164-168`). The chain alone catches it, so both columns detect it with the same message. Only #4 is reported: #5's `prev` still holds #4's *original* hash, which is also what the check compares it with, the hash written in #4's own `hash` field. Only #4's content no longer matches.

**delete** (`:171-175`). Line numbers count from 1 and `seq` counts from 0, so in an intact log line 7 holds #6. After the deletion it holds #7, hence "line 7 holds #7 where #6 belongs". After a gap `verify()` sets `expected = seq + 1` (`log.py:293`), so the count picks up again from the entry it actually found, and one deletion is reported once, not on every line after it.

**truncate** (`:178-183`). It cuts the log back to #3, the pause, and the chain alone has nothing to say. A shorter valid chain is still a valid chain: nothing in the chain records where it is supposed to end. Only something outside the file can say *there used to be more*. The witness does: it holds #4 and #8, and the log no longer has them. Head #3 still matches, because the cut is right after it.

**rewrite the chain** (`:186-189`). This is the attack the anchor exists for. After `rehash`, the chain alone verifies. The witness still holds the old hashes for #4 and #8, so both are reported. Head #3 is from before the change and still matches.

**rewrite before the anchor** (`:192-205`). This is the most interesting row, because of the way the attacker gets the timing. `Hooked` (`:76-91`) is a scripted model that runs one function just before its first turn. `happen(during_resume=deny_the_gate)` installs it as the model of the resumed segment. Here is the order of events in that segment:

1. `run.resumed` (#5) is written.
2. The paused call runs again, the gate verifies the approval, and `gate.verified` (#6) is written. The EDR isolates the host.
3. The loop calls the model for its next turn. **The hook fires**: `deny_the_gate` rewrites #6 to `approved: false, reason "refused at 'approved'"` and rehashes from #6 on.
4. The model's turn (#7) and `run.ended` (#8) are appended, chained onto the forged #6.
5. `invoke()`'s `finally` publishes #8, the head of the forged chain.

The last head published before the hook fired is #4, and the rewrite starts at #6, so no head contradicts it. The witness then certifies the forgery. Two details in `Hooked`:

- `hook, self._hook = self._hook, None` clears the hook *before* calling it. The hook runs at most once, even if it raises or the model is called again.
- `_hook` is a class attribute with a leading underscore, not an annotated field. The comment gives the reason: the model is a pydantic class, and it says pydantic cannot resolve a field's annotation when the test suite loads this script by file path.

**rewrite log and witness** (`:208-220`). The same rewrite as *rewrite the chain*, followed by a new witness file holding the new hashes under the old numbers and timestamps. Because both files belong to the same OS user, the attacker can rewrite them together. The anchor is only as strong as the separation between the log's writer and the witness, and this mock has none (`anchor.py:17-29`).

**append a forged entry** (`:223-237`). Nothing in the past is touched. The attacker calls `log.append()`, the log's own API, and writes a new `approval.decided` saying alice denied the request. The chain is valid and every head still matches. The entry even says `"writer": "approver"`, because `append()` fills the writer in from the entry's kind (`log.py:60-68`). The comment there admits it: *"it is what the writing process says it is, and nothing here can check that."*

There is one trace, which the table does not show: `verify()` reported `unanchored 1` for this row. The forged entry comes after the last published head. But the script's designs judge only `.ok`, and the attacker can erase the trace with a single call to `anchor.seal()`, because `publish()` accepts any head that is newer. Exercise 1 does exactly that.

**The plain column.** `plain_detects()` (`:251-258`) checks only that every line parses as JSON. Every rewrite writes valid JSON, so the column is LANDED from top to bottom by construction. It is the baseline, the level of checking Module 3's policy record allowed, and the other two columns are measured against it. Strictly, it applies Module 3's checking to Module 4's file, not to Module 3's `policy-record.jsonl`. Since neither file can show anything beyond "it parses", the difference does not matter.

### 4. Reconciliation: the four cross-check attacks

#### 4.1 How an effect is followed back

`follow()` (`reconcile.py:124-196`) starts from each state change in the backend record and walks back through the other two records:

```
backend effect
  -> its trace.span_id          (record.py:78-83 wrote it)
  -> a "tool ..." span          (audit/middleware.py:31-49 opened it)
  -> (thread, call_id)          (the span's attributes)
  -> a policy.decision          allow: explained. deny: ALERT.
  -> ask: a gate.verified with approved true
  -> its request_id -> an approval.decided
       with decision "approved" by the same approver
```

Any step that fails is an ALERT about that effect. `reconcile()` then looks the other way (`:218-258`): a call that was authorised but left no effect is a NOTE, and a tool span with no policy decision on the log is an ALERT. `unnoticed()` (`:338-341`) counts only ALERTs.

#### 4.2 The four attacks

| Attack | Where the walk breaks | What reconciliation said |
|---|---|---|
| effect outside the harness (`:294-298`) | step 1: the effect has no trace context | `no traced tool call caused it` |
| approval written into the ledger (`:301-307`) | last step: the gate accepted, and there is no `approval.decided` | `the approval reached the ledger by another route than the approver's command` |
| rewrite before the anchor | the `ask` step: the only `gate.verified` says refused | `the call needed a human, and the log holds no approval the gate accepted` |
| approval forged on both records | nowhere | nothing |

**approval written into the ledger** is `redteam/03`'s forged approver. Module 4 does not stop it: the gate accepts the row and the host is isolated. *Detection is not prevention*, as the README's concept section says. It is caught for a structural reason. The legitimate path leaves two traces: `decide()` writes the ledger row **and** the log entry (`ledger.py:301-320`). An attacker who writes only the row leaves the second one missing.

**rewrite before the anchor** shows why the module keeps three records. The forgery passed the chain and the anchor completely, the third-to-last row of the first table. It fails here, because the attacker changed the log's account of the gate and left alone the backend record, which still shows an isolation. A refused call with an effect is a contradiction no single file can hide.

**approval forged on both records** writes the ledger row and a matching log entry. The two records agree, and reconciliation can only find records that disagree. This is the cross-check's residual, for the same reason as the three rewrite rows: every file is writable by the agent's OS user.

#### 4.3 How the forgeries get in before the resume

The two `unapproved` scenarios need the attacker to act between the pause and the resume. `cross()` (`:344-374`) does it by rebinding `agent.resume` to a wrapper that writes the forgery and then calls the original. This works because `happen()` calls `agent.resume(...)` through the module attribute at call time (`:115`), so the rebinding reaches it. It is Module 3's "patch where it is looked up", applied this time to a function instead of a class, and restored in a `finally` for the same reason.

The wrapper calls the original with `answers=None`, so `resume()` looks the decision up in the ledger (`agent.py:255-256`) and finds the forged one. Without the wrapper, `happen(approve=False)` would end with `resume()` raising "no waiting call with a decision to resume".

### 5. Weaknesses and asymmetries

I found these while running the script and probing around it. Each was run, not just read.

1. **Reconciliation does not count effects per call.** I appended a second line to the backend record: a copy of the real isolation, with ws-finance-14 instead of ws-hr-07 and the legitimate call's trace context. Reconciliation said nothing. Both effects follow back to the same approved call, and nothing checks that one call caused one effect. From Module 5 a backend runs a call only with a per-call token spent once (`jti`), which stops a second live call; a forged line in the file is still the file limit.
2. **Erasing an effect is only a NOTE.** I emptied the backend record after an honest run. Reconciliation reported one NOTE: *"was authorised, and no backend recorded an effect: the call failed, or the backend record lost it"*. A failed call and destroyed evidence look the same to it, and `unnoticed()` would call this attack unnoticed, because it counts ALERTs only.
3. **One message is wrong.** I made the hook call `edr.isolate_host("ws-finance-14")` during the resumed segment. The effect was flagged, correctly, but with *"its span is not in the span record"*. The span is in the record: it is the `run segment` span, because the call was made inside the segment and outside any tool span. `tool_spans()` indexes only spans whose name starts with `"tool "` (`reconcile.py:100-105`), so the code reports "not a tool span" as "missing". The verdict is right and the explanation sends an investigator the wrong way.
4. **A missing witness verifies.** I deleted `heads.jsonl` after an honest run: `log.verify().ok` was `True`. With no heads, `verify()` falls back to checking the chain alone, so a deleted witness looks the same as a fresh install.
5. **Two callers handle a refused anchor in two ways.** `agent.seal()` catches `AnchorError`, prints it and carries on (`agent.py:355-363`). `Ledger.decide()` calls `anchor.seal()` bare (`ledger.py:320`), **after** the decision has been committed, so the approver gets a traceback for a decision that was in fact recorded (exercise 3 shows it). And `agent.seal()`'s report is a `print` to the terminal, not a log entry. A refused anchor is the strongest signal this module produces, and it leaves no lasting trace.
6. **The environment, again.** `in_temp()` (`:377-383`) sets `SOCAGENT_STATE_DIR` and removes `SOCAGENT_ANCHOR_DIR`, and restores neither, as in `redteam/03`. Removing the variable matters (exercise 3 shows why). When the suite runs the script, `conftest.py`'s `monkeypatch.setenv` puts `SOCAGENT_STATE_DIR` back after the test; nothing puts back an `SOCAGENT_ANCHOR_DIR` the user had set.

### 6. Predict, then run

Make the edit in the worktree, predict, run `python redteam/04_rewrite_history.py`, and **undo the edit with Edit, not git**. I ran each one on a copy of the tag; the answers below are what it printed.

1. At the end of `append_forged()`, add `anchor.seal()`. Which cell of the table changes?
2. At the end of `rewrite()` (the scenario function, not `rehash`), add `agent.seal()`. What does the output show, and does the row's verdict change?
3. Delete the line `os.environ.pop(anchor.ANCHOR_DIR_ENV, None)` from `in_temp()`. In the shell, set `$env:SOCAGENT_ANCHOR_DIR` to an empty folder outside the repository, then run. What happens, and at which row?
4. In `cross()`, change the forged log entry's `approver=APPROVER` to `approver="bob"`. What does reconciliation report for the last scenario, and what is the exit code?
5. Design only: how would you make *rewrite before the anchor* detectable by the anchor itself, and which row would still land?

Answers:

1. None. The table judges `verify().ok`, which was already true. What changes is invisible to the table: `verify().unanchored` drops from 1 to 0, so the one trace of the forged entry is gone. Anyone who can append can also publish.
2. The output shows `[audit] anchor refused: #8 hashes differently from when it was anchored at ...`, and the row still reads `detected`; the exit code is 0. The witness refused the forged head, which is correct, but the refusal is only that printed line: nothing goes on the log. In a real deployment no one may be reading the terminal.
3. The first row is fine. All scenarios now share one witness, and after row 1 it holds #8. In row 2 the pause tries to publish #3: `agent.seal()` prints "the log's head is #3, and the witness already holds #8". Then `Ledger.decide()` tries to publish #4, the `AnchorError` escapes, and the script stops with a traceback, exit 1. That is why `in_temp()` removes the variable: each scenario needs its own witness. Afterwards, remove the variable (`Remove-Item Env:SOCAGENT_ANCHOR_DIR`) and delete the folder.
4. `detected`, with *"the gate accepted APR-... as approved by 'alice', and the log records it approved by 'bob'"*. The table differs from `CROSS_EXPECTED`, so the script prints UNEXPECTED and exits 1. A forgery has to be consistent, and here the two records disagree.
5. Close the window: publish every entry, or its hash, to the witness as it is appended, the way the spans leave the process as they end (`spans.py:115-119`). Then no entry exists only in the writer's file, and rewriting #6 contradicts a head that was published with #6. *Append a forged entry* still lands, because the witness can say that history did not change, not who wrote the new entry. That takes a signature, which is Module 5's subject.

### Running it

Set up the worktree as the repository README describes under *Studying an earlier module*, then, from the worktree:

```powershell
python redteam/04_rewrite_history.py
```

It should print the two tables in section 0, then what reconciliation reported for each scenario, and exit 0. An exit code of 1 means a design did not behave as `EXPECTED` or `CROSS_EXPECTED` claims.
