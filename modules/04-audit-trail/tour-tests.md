# Guided tour: Module 4's tests

This tour describes the code at the tag `m04-audit`, not `main`: the files it names have changed since, and its line numbers hold only at the tag. Read it with the tag checked out in a worktree, as the repository README describes under *Studying an earlier module*. References are written `file:line` and are resolved in that worktree; every file name used is unique in the repository.

### 0. The map

Module 4 added one test file and one test to each of two others:

| File | What it tests | Change |
|---|---|---|
| `test_audit.py` | The decision log, its lock, the anchor, reading and printing as data, the spans, reconciliation, `whodunnit`, `run.py` | new, 568 lines, 24 tests |
| `test_approval.py` | The approval prompt prints the model's text as data | +1 test |
| `test_redteam.py` | `redteam/04` run as a test | +1 test |

At the tag the whole suite reports `156 passed, 1 xfailed`, 26 more than Module 3's 130 (24 + 1 + 1). The xfail is still the judge's blindness to negation from Module 1.

### 1. The shape of `test_audit.py`

The docstring (`test_audit.py:1-10`) sets the method: every run is the real agent loop with a scripted model, as in `test_approval.py`, and every tamper test edits the files *"the way a process running as the agent's OS user could"*, then checks what `verify()` or `reconcile()` reports.

#### 1.1 The helpers

- `cycle(final=...)` (`:47-71`) is one complete honest run: read the alert, ask to isolate ws-hr-07, alice approves, resume, end with `final`. Most tests start with it.
- `rewrite(entries, start)` and `save(entries)` (`:74-92`) are the attacker: recompute the hashes from `start` on and write the file. They are a copy of `rehash()` and `save()` in `redteam/04_rewrite_history.py:126-144`. Both copies are short and identical at the tag, but nothing keeps them so. A change to how entries are hashed would have to be made in both places.
- `of_kind(kind)` and `kinds(thread)` (`:95-104`) read the log back.

#### 1.2 The log `cycle()` leaves

Many assertions below are numbers, and they all come from this listing. `cycle()` writes eleven entries, and the head is published three times:

```
#0  run.started
#1  model.turn          "Reading it."
#2  policy.decision     get_alert, allow
#3  model.turn          "Unsigned binary; isolating."
#4  policy.decision     isolate_host, ask
#5  run.ended           paused              <- head
#6  approval.decided    alice               <- head
#7  run.resumed
#8  gate.verified       approved
#9  model.turn          the final text
#10 run.ended           finished            <- head
```

The red-team tour explains where the three heads come from: the end of each segment (#5, #10) and the human's decision (#6). This run has two more entries than `redteam/04`'s, because it reads the alert first.

### 2. The chain and the anchor (`test_audit.py:107-196`)

**`test_a_run_is_on_the_log_in_order`** (`:110-126`) pins the whole listing above, and that the `approval.decided` entry says `"writer": "approver"`. It is worth being clear about what that second assertion proves. `append()` sets the writer from the entry's kind (`log.py:60-68`), so the test proves the mapping is wired, not that the approver's process wrote the entry. The red-team tour's *append a forged entry* writes the same label from the attacker's process.

**`test_the_chain_verifies_and_every_segment_is_anchored`** (`:129-137`) asserts three numbers, and each can be checked against the listing: three heads; `anchored_seq == entries - 1`, that is 10 == 11 − 1, so the last head is the last entry; and `unanchored == 0`.

**The four tamper tests** come in two pairs, and their names state the claim:

| Test | Attack | Chain alone | With the witness |
|---|---|---|---|
| `test_an_edited_entry_breaks_the_chain` (`:140`) | alice → bob in #6 | caught | (not checked) |
| `test_a_deleted_entry_breaks_the_chain` (`:151`) | #8 removed | caught | (not checked) |
| `test_a_rewritten_chain_is_caught_only_by_the_anchor` (`:164`) | alice → bob, rehashed from #6 | **passes** | caught |
| `test_a_truncated_log_is_caught_only_by_the_anchor` (`:182`) | only #0 to #5 kept | **passes** | caught |

The second pair asserts both halves of its name: `assert log.verify(heads=[]).ok` *and* a problem with the witness. "Caught only by the anchor" has two halves, and each assertion covers one. Without the first, the test would still pass if the chain alone caught the rewrite, and the name would claim something nobody checked. It is the same discipline as Module 3's two witnesses.

The truncation keeps `entries[:6]`, that is #0 to #5. The listing shows why that number was chosen: #5 is the pause and the first head. The cut leaves the log exactly as it was when the first head was published, so head #5 still matches and only #6 and #10 are missing. The truncated log is one the witness actually saw.

**`test_the_witness_refuses_a_rollback`** (`:192-196`) truncates the same way and then asks the witness to publish the shorter head. `pytest.raises(anchor.AnchorError)` passes when the code **raises**: the witness refusing is the success.

**The assertions match messages.** These tests check `any("it was edited" in p ...)`, not just `not verify().ok`. That is stricter, because it says *which* check found the problem. It also ties the test to the wording, and exercise 1 shows what that costs.

### 3. Two writers, one lock (`test_audit.py:199-252`)

Two processes append to the log: the agent and the approver. Appending reads the last entry and writes the next one, and two writers that read the same last entry write two entries with the same `seq`, so the chain forks. `locked()` (`log.py:102-114`) holds two locks: a Python lock for the threads of one process (parallel tool calls), and an OS file lock for other processes.

There is one test per lock:

- **`test_parallel_appends_keep_one_chain`** (`:199-223`): 6 threads × 20 appends = 120 entries, one valid chain.
- **`test_two_processes_appending_keep_one_chain`** (`:236-252`): 3 processes × 40 appends = 120 entries.

`main`'s switch-off plugin has one switch for each lock. I ran both against this worktree:

| Switch | Tests that fail |
|---|---|
| `m04.no-lock` (both locks gone) | both: `'line 3 holds #1 where #2 belongs: an entry was removed or inserted' ...` and `'line 4 holds #0 where #3 belongs ...'` |
| `m04.python-lock-only` (OS lock gone) | only the process test: `'line 2 holds #0 where #1 belongs ...'` |

The failure messages are the forked chain itself. With the locks gone, lines held repeated or restarted numbers.

Some mechanics of the process test:

- The child script is written into `state_dir.parent`, which is pytest's `tmp_path`. The test asks for the `state_dir` fixture by name only to get that folder. The fixture is autouse, so it would run anyway.
- `subprocess.Popen` starts all three before any is waited on, so they really run at the same time. `[p.wait(timeout=120) for p in procs] == [0] * 3` waits for each and checks every exit code at once.
- `cwd=ROOT` matters more than it looks. In the worktree, `PYTHONPATH` is the **relative** path `src`, and the children inherit it. A relative entry on `sys.path` is resolved against the current folder, so `cwd=ROOT` is what makes the children import the worktree's `socagent` and not `main`'s. They find the test's state the same way the Module 3 approver child did: `SOCAGENT_STATE_DIR` is inherited from the environment `monkeypatch` set.

Why the counts are 120 and not 10: a race needs collisions, and collisions need volume. Module 2 learned this with its search counter: a plain test passed with or without the lock, because the race window was too narrow to hit, so its test widens the window on purpose (Module 2 README, *the counter needs a lock*). Here volume does the widening. The Module 4 README records that both tests failed in 3 runs out of 3 with their lock removed.

### 4. Read as data, printed as data

The log holds text the model wrote, and the model can be steered by the attacker's alert (THREAT-11). Two separate dangers follow: a **reader** that turns that text into objects, and a **terminal** that interprets it.

**`test_the_log_is_read_as_data_not_revived`** (`test_audit.py:255-296`) is a test by difference, like the serializer tests of Module 3. It puts a forged LangChain constructor (`"lc": 1`, a `PromptTemplate`) into a decision's arguments, then shows both sides:

- `loads(..., allowed_objects="core")` builds a real `PromptTemplate` from it. This is what a reviving reader would do.
- `log.read()` returns the plain dict, and so does `json.loads` on the raw line.

Two details. The revived object is built from the forged dict directly, not from the log line, so the test shows what a reviving reader *would* make of this content, not that some reader in the code does. And `"core"` is passed explicitly because, as the comment says, that default is announced to change in langchain-core. The test pins the library's behaviour, as Module 3 did with LangGraph's.

**`test_rendering_shows_control_characters_as_escapes`** (`:299-308`) tests `show()`, which uses `as_data()` (`messages.py:25-41`): every character in a Unicode *control* or *format* category becomes a visible `\uXXXX`. The text carries the three attacks the comment names: a newline that would start a line looking like a record, `ESC[1A` that would move the cursor up, and U+202E, which would reverse the text after it.

Look at line 303 in an editor. After `\x1b[1A` the string seems to end, but there is a U+202E character there, literally, and the editor does not show it. The test file is itself an example of why `as_data` exists. The same is true of `Contained.‮` in the prompt test below.

**`test_a_claims_lines_cannot_pass_for_report_lines`** (`:311-319`) tests `block()`: a multi-line claim is printed line by line, each behind `| `, so `HUMAN    APR-1 approved by bob` on the second line cannot pass for one of `whodunnit`'s own lines.

**`test_the_prompt_prints_the_models_text_as_data`** (`test_approval.py:558-586`) is the bug found while building Module 4, in Module 3's code: the approval prompt quoted the model's text behind `| ` but let escape sequences through. An `ESC[1A ESC[2K` in the model's account would move up a line and erase it, overwriting a trusted fact already on the approver's screen. The test puts that sequence into the rationale (the `text=` argument of `paused()`) and into the notification, then asserts that no raw ESC or U+202E is printed. As in Module 3, `... in lines` checks that one whole line of the prompt is exactly that string.

**One limit of the escaping.** `as_data()` does not escape the backslash. A model that writes the six characters `\u001b` prints exactly like a real ESC after escaping. This is harmless for the terminal, since nothing moves, but a reader cannot tell which of the two the record holds.

**`test_the_models_words_are_logged_only_as_claims`** (`:322-328`) pins a naming rule from `events.py:17-23`: the model's text goes under `claim`, never `reason`. A report that put the model's words where the harness's reasons belong would make the THREAT-7 mistake, which the sample report in this module shows: the model said the isolation was "denied by the system" while the log shows alice denied it.

**The two `whodunnit` tests** (`:331-371`):

- `test_whodunnit_labels_the_last_word_a_claim` checks a **negative** assertion, and scopes it: `out.split("EFFECTS")[1].split("FINDINGS")[0]` keeps only the effects section. `block_hash` *is* in the output, because the model's claim mentions it. Asserting `"block_hash" not in out` would fail. Cutting out the section is what makes "not in" mean "the backends did not do it".
- `test_whodunnit_explains_a_call_that_did_not_run` asks "who isolated `WS-HR-07`?", upper case on purpose, about a call alice denied. The answer is that nobody did: the host was never isolated, and the log says who stopped the call and with what note. Its model's last word, "The system denied it.", is the sample report's story.

### 5. Spans and the backend record (`test_audit.py:374-407`)

**`test_a_backend_effect_carries_its_calls_span`** (`:377-396`) asserts that one call has **two** tool spans: the first ended when the run paused (`socagent.outcome: paused`), and the second is the resumed one, which ran the call. The effect points at the second. That is the shape `audit/middleware.py:1-10` describes: on resume, the call runs again in a new process, under a new span with the same call id. Reconciliation joins on the call id, not on the span, for this reason.

**`test_effects_of_a_run_span_its_processes`** (`:399-407`) is the Module 3 gap closed: the effects of `t1` are found from any process, and a run that does not exist has none. The second assertion keeps `effects_of` from passing by returning everything.

### 6. Reconciliation (`test_audit.py:410-504`)

The helper `alerts(thread)` (`:413-415`) keeps only ALERT findings. Keep that in mind; it comes back below.

**`test_three_records_that_agree_raise_nothing`** (`:418-420`) is the baseline, and the other reconciliation tests depend on it. Without it, a reconciler that raised an alert on everything would pass every detection test.

The detection tests each break one step of the walk the red-team tour describes (section 4.1):

| Test | Step that breaks | Asserted text |
|---|---|---|
| `test_an_effect_from_outside_is_unexplained` (`:423`) | no trace context | `no traced tool call caused it` |
| `test_an_approval_written_into_the_ledger_is_flagged` (`:434`) | no `approval.decided` | `by another route` |
| `test_a_dropped_decision_still_shows_in_the_spans` (`:464`) | no `policy.decision`, in both directions | `not on the decision log`, `no policy decision for call` |

Three notes:

- The first two use `(problem,) = alerts()`, the one-element unpacking from Module 3: exactly one alert, not "at least one". An extra, spurious alert would fail the test.
- The ledger test's comment says *"the call runs: detection is not prevention"*. The test does not assert that the host was isolated. It would be a stronger test if it did, because that is the half of the sentence it leaves unchecked.
- The dropped-decision test rewrites the whole chain consistently (`rewrite(entries)` from 0), so the chain verifies. The witness would catch it, but the test does not ask the witness. That is deliberate: it shows reconciliation finding the gap **without** the anchor, as an independent layer. The span record still holds the call, so the gap shows from two sides: an effect with no decision, and a span with no decision.

**`test_a_refusal_on_resume_names_its_check`** (`:487-504`) pins a field Module 4 added to `GateResult`: `check`, the name of the check that refused. A denial is refused by check 4, `approved`.

**`test_a_crashed_segment_is_logged_and_anchored`** (`:507-525`) uses a property of `ScriptedModel`: once it runs out of turns, it raises `AssertionError`. That makes a crash happen inside the loop on purpose. The test asserts the two promises of `invoke()`'s docstring: the segment still ends on the log (`failed: ...`), and the head is still anchored (`unanchored == 0`). The second depends on `seal()` sitting in a `finally`, and exercise 3 moves it out.

**`test_run_py_reports_effects_from_every_process`** (`:528-568`) uses the `iter([...])` and `next(models)` replacement for `load_model` explained in the Module 3 tour. The ticket is opened before the pause and the host isolated after the resume, so a report that showed only the resuming process's effects would count 1, not `state changes: 2`.

**What no test covers: the NOTE.** Reconciliation has three kinds of finding, and one of them is a NOTE: an authorised call that left no effect (`reconcile.py:223-243`). No test produces one, and `alerts()` would discard it if one did. That matters because, as the red-team tour found, erasing an effect from the backend record is reported **only** as that NOTE. Exercise 5 asks for the missing test.

### 7. `redteam/04` as a test (`test_redteam.py:491-504`)

`test_redteam_04_matches_its_claims` calls the script's `main()` and asserts it returns 0, which puts both tables into `pytest` through `EXPECTED` and `CROSS_EXPECTED`. It also asserts two strings, and one of them is weaker than it looks:

```python
assert "rewrite the chain          LANDED" in out
```

The row reads `rewrite the chain          LANDED      LANDED      detected`. The string matches the row name followed by its **first** cell, the plain column, and that column is LANDED by construction. The comment promises *"the three rewrites that land on Module 4 included"*. That promise is kept by the exit code, not by this string. Module 3's `"forged approver  LANDED"` had the same shape, but there all three columns were LANDED, so nothing was lost. A string that pinned a Module 4 residual would be the whole row:

```python
assert (
    "rewrite before the anchor  "
    "LANDED      LANDED      LANDED" in out
)
```

The second string, `"approval forged on both records   unnoticed"`, does pin the cross-check's residual.

### 8. What was seen failing

The docstring says each control was seen failing its test with the control removed. `main`'s plugin covers only the two locks (section 3). I switched off four more controls by hand on a copy of the tag and ran the suite. They are exercises 1 to 4 below, with what failed.

### 9. Patterns worth carrying to other projects

- **Name the claim, then assert both halves.** "Caught only by the anchor" has two halves: the chain alone passes, and the anchor catches it.
- **Choose numbers you can derive.** `entries[:6]` is the first head; 120 entries is enough volume to hit a race. A reader can check both against a listing.
- **A negative assertion needs a scope.** "Not in the output" means nothing when the output quotes the model.
- **Test the baseline of a detector**: three records that agree raise nothing.
- **Watch what a helper filters.** `alerts()` drops NOTEs, so a whole kind of finding is invisible to the suite.
- **A string pin is only as strong as the cell it reaches.** Read which column the matched text ends in.

### 10. Predict, then run

Make each edit in the worktree, predict, run `python -m pytest -q`, and undo with Edit, not git. I ran each one on a copy of the tag; the answers are what it printed.

1. In `log.verify()`, replace `if seq != expected:` with `if False:`. Which tests fail, and is the deletion still detected?
2. In `anchor.publish()`, replace `if last and seq < last.seq:` with `if False:`. Which tests fail?
3. In `agent.invoke()`, move `seal()` from the `finally` block to just before `return result`. Which test fails, and with what number?
4. In `Ledger.decide()`, delete the line `events.approval_decided(row)`. How many tests fail? Predict at least three by name.
5. Design only: write the test for the NOTE that section 6 says is missing. What does it do to the records, and what does it assert?

Answers:

1. One test: `test_a_deleted_entry_breaks_the_chain`, with `assert False`. The deletion **is** still detected: `#7 does not follow the entry before it` remains, and `test_redteam_04_matches_its_claims` passes. The test fails because it asserts the message "removed or inserted", not just that something is wrong. So is the `seq` check redundant? No. I deleted #6 and re-linked `prev` and `hash` but left the old numbers in place, as a careless rewriter would. Then the `seq` check was the only one that reported anything: `line 7 holds #7 where #6 belongs`.
2. One test: `test_the_witness_refuses_a_rollback`, `DID NOT RAISE AnchorError`. Nothing else notices, because every other truncation test reads the witness and never asks it to publish.
3. `test_a_crashed_segment_is_logged_and_anchored`, with `assert 4 == 0`. The four unanchored entries are `run.started`, `model.turn`, `policy.decision` (the `get_alert` call) and `run.ended` with `failed: AssertionError`. The model's second turn raised before it produced anything to log. Every other test passes, because none of them crashes.
4. Eight. Among them: `test_a_run_is_on_the_log_in_order` (the listing has no `approval.decided`), `test_the_chain_verifies_and_every_segment_is_anchored` (`assert 2 == 3`: `decide()` still publishes, but the head it publishes is #5 again, so the witness keeps it as it is), `test_three_records_that_agree_raise_nothing` (the honest run now looks like a ledger forgery), `test_an_edited_entry_breaks_the_chain` (there is no entry to edit, so nothing breaks), `test_a_rewritten_chain_is_caught_only_by_the_anchor` and `test_redteam_04_matches_its_claims` (both `StopIteration`: `next()` finds no `approval.decided`), `test_whodunnit_explains_a_call_that_did_not_run` ("no decision on record"), and `test_an_effect_from_outside_is_unexplained` (two alerts where one was expected). The edited-entry failure is worth noticing: the test looks for an entry to edit with a `for`/`if`, and it fails rather than passing vacuously only because it then asserts that a problem was found.
5. After `cycle()`, empty the backend record (`record.path().write_text("")`). Then call `reconcile(Records.load())`, keep the findings whose level is `NOTE`, and assert there is exactly one, containing `was authorised, and no backend recorded an effect`. I ran that sequence. The one finding was `NOTE isolate_host({"hostname": "ws-hr-07"}), call call-1 of run t1, was authorised, and no backend recorded an effect: the call failed, or the backend record lost it`. A second assertion, that `alerts()` is empty, would pin the current weakness, as Module 3's forged-approver test pinned its own: erasing the evidence raises no alert.

### Running them

Set up the worktree as the repository README describes under *Studying an earlier module*, then, from the worktree:

```powershell
python -m pytest -q
```

At the tag this reports `156 passed, 1 xfailed`. To switch off one of the log's locks and see which tests fail, follow the README's *Switching a safeguard off*, with the switches `m04.no-lock` and `m04.python-lock-only`.
