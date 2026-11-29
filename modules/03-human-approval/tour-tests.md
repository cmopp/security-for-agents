# Guided tour: Module 3's tests

This tour describes the code at the tag `m03-approval`, not `main`: the files it names have changed since, and its line numbers hold only at the tag. Read it with the tag checked out in a worktree, as the repository README describes under *Studying an earlier module*. References are written `file:line` and are resolved in that worktree; every file name used is unique in the repository.

### 0. The map

Module 3 added two test files and changed a third:

| File | What it tests | Size |
|---|---|---|
| `test_approval.py` | The gate, end to end: pause, decide, resume, the seven checks, the approver's prompt, the two command lines | 644 lines, the core of this tour |
| `test_checkpoint_serde.py` | The checkpoint deserializer, a security control of its own (THREAT-11) | 188 lines |
| `test_redteam.py` | The judge's new labels, and the Module 3 red-team script run as a test | +124 lines |

At the tag the whole suite reports `130 passed, 1 xfailed`. The xfail is the judge's known blindness to negation from Module 1, not anything in Module 3.

### 1. The decision that shapes `test_approval.py`

The file's docstring (`test_approval.py:1-11`) states it: *every test runs the real agent loop with a scripted model, pauses it at the gate, writes a decision into the ledger, and resumes it from the checkpoint.* And the contrast: *"The first version of this course never ran interrupt() in its tests; its gate was tested by calling verify() by hand."*

Why that matters: most of what can go wrong with an approval gate happens *around* `verify()`, not inside it.

- On resume LangGraph re-runs the paused tool call from the top, so everything above `interrupt()` runs twice (`gate.py:17-22`). A test that calls `verify()` directly never sees that second run.
- The answer the gate receives has crossed the checkpoint and the `Command(resume=...)` machinery, keyed by interrupt id. A hand-built `answer` dict skips all of it.
- The gate on resume is a **new object** in what may be a new process. Only a real resume proves nothing was carried in memory.

The cost is speed: each test builds and runs a real graph, so the file takes seconds rather than milliseconds. The design accepts that cost on purpose.

### 2. The vocabulary: fixtures and helpers

#### 2.1 The fixtures in `conftest.py` that make this possible

`conftest.py:14-20` is an **autouse** fixture: pytest applies it to every test without the test asking for it. It points `SOCAGENT_STATE_DIR` at a fresh `tmp_path` folder through `monkeypatch.setenv`, which pytest undoes after each test.

That one variable is enough because every piece of persistent state finds its file through `record.state_dir()`: the backend record, the policy record, the ledger (`ledger.py:97-98`) and the checkpoint database (`checkpoint.py:81-82`). So every test gets its own empty ledger and its own empty checkpoint for free, and tests can start runs, forge rows and restore snapshots without touching each other.

Compare this with the red-team script, which set the same variable with a bare `os.environ[...] =` and never restored it. Here `monkeypatch` does the restoring. This is the discipline the red-team tour said a test would need.

The second autouse fixture, `seed_data` (`conftest.py:23-36`), is the Module 1 review fix: alerts and telemetry live in module-level stores, so each test gets a copy.

#### 2.2 The helpers (`test_approval.py:41-100`)

These eight small functions are the language the tests are written in. Read them once and every test reads like a sentence.

- `paused(*calls)` starts a run whose single model turn makes `calls`, and **asserts** it paused. A test built on it cannot silently test a run that finished.
- `resume(result, answers, *turns)` rebuilds everything from the thread id alone, "as a new process would", with a new `ScriptedModel`. It returns the model too, because the model is the witness of what the agent was told.
- `request_id(result, tool)` uses `(rid,) = [...]`. Unpacking into a one-element tuple is a compact assertion: it raises unless the list holds **exactly one** item. You will see this idiom throughout the file (`(waiting,) = result.pending`, `(line,) = ...`).
- `approve(rid, ...)` goes through `Ledger.decide()`, the legitimate path, with all its checks.
- `changes()` reads the **backend record**: what was done to the world.
- `told(model)` reads `model.seen[0]`, the first prompt the model received after the resume, and returns its tool results by tool name. `ScriptedModel` keeps every prompt it is given (`scripted.py:84-105`) precisely so that a test can ask this.
- `edit_ledger(sql, ...)` is the attacker: raw SQL, bypassing `decide()`. Its docstring names who that is: *a process running as the agent's OS user*.

Notice the pair `changes()` / `told(model)`. Almost every refusal test asserts **both**: nothing happened (`changes() == []`), and the model was told why (`"..." in told(model)[...]["approval"]`). One without the other would be half a test. A gate that refused silently would leave the model retrying blind; a gate that sent the right message but ran the call anyway would be worse.

### 3. Walking through `test_approval.py`

The file is divided by comments into sections. I follow them in order.

#### 3.1 Pause, decide, resume (`test_approval.py:103-202`)

**`test_an_approved_call_runs_once_resumed`** (`:106-117`) is the happy path, and it has a line many happy-path tests forget: `assert changes() == []` *after* the approval and *before* the resume. Deciding writes the ledger and nothing else; the host is isolated only when the run resumes. The last line checks `spent_at`, and that turns out to matter: with check 7 switched off, this is one of the tests that fails (section 3.3).

**`test_a_paused_run_resumes_in_another_process`** (`:120-166`) is the strongest test in the file. It starts the run in the pytest process, approves through the CLI in a **second** process (`subprocess.run([... "-m", "socagent.approval.cli", ...])`), and resumes in a **third** (`python -c code`). The comment says what it proves: *"Nothing about the paused run lives in this process's memory."* Some mechanics to notice:

- The child processes find the test's temporary state because they inherit the environment, including the `SOCAGENT_STATE_DIR` that `monkeypatch` set. The third call passes `env=dict(os.environ)` explicitly; inheritance is the default anyway, so the argument documents the dependency rather than creating it.
- `sys.executable` runs the children with the same interpreter as pytest, so they see the same packages.
- The resumer's code is built as a string with `!r`, which writes the thread id and the path as valid Python literals.
- Each `assert` carries a second argument, `approver.stdout` or `resumer.stderr`. When the assertion fails, pytest prints it. Without it, a failure in a child process would show only "returncode was 1", with the reason lost in the child.

**`test_a_denial_reaches_the_model_with_the_note`** (`:169-180`) is the denial side: the note the approver typed ("wrong host") reaches the model's context, so the model can do something sensible with the refusal.

**`test_the_policy_record_keeps_one_line_per_call`** (`:189-202`) tests the consequence of the re-execution on resume. The policy middleware calls `decisions.append()` before `gate.wait()`, so it calls it on the first pass *and* again on resume. `append()` skips the second line when it matches the first (`decisions.py:35-49`). The test pins the result: the record holds exactly one line for the call, naming the ledger request. If someone broke that skip, the audit trail would double-count every approved call, and this is the test that would say so.

#### 3.2 Parallel gated calls (`test_approval.py:205-256`)

When one model turn makes two gated calls, the run has **two** interrupts. `test_parallel_gated_calls_are_answered_one_by_one` (`:208-229`) shows the design: approve one, resume, and only that one runs; the other keeps waiting (`(waiting,) = after.pending`), and `agent.pending()` agrees with what the resume returned.

**`test_a_bare_resume_of_two_calls_is_refused`** (`:232-256`) is unusual: it tests **LangGraph's** behaviour, not this course's. It builds the graph by hand and resumes with a single value instead of a map keyed by interrupt id, and expects LangGraph's `RuntimeError("multiple pending ...")`. The comment says why it exists: *"Why resume() answers every interrupt by its id: this is the error the first version of this course raised on every parallel pair."* A design decision justified by a library behaviour is fragile, because the library can change. Pinning the behaviour in a test turns that into a tripwire: if a LangGraph release stops raising, this test fails, and someone rereads the decision. You will see the same idea, made explicit, in `test_checkpoint_serde.py`.

#### 3.3 The seven checks (`test_approval.py:259-482`)

This is the heart of the file. Three design choices make it work.

**The names follow the checks.** `test_1_...` to `test_7_...` match the order of `CHECKS` in `gate.py:49-57`, and `test_the_gate_has_seven_checks` (`:262-264`) ties the number in the README to the tuple's length. If someone adds an eighth check to the tuple, this test fails, a reminder that the README's count, and the set of numbered tests, need an eighth too.

**Each test is built to reach its own check and no further.** `verify()` runs its checks in order and stops at the first that fails. So a test for check *n* must pass checks 1 to *n*-1 and fail only at *n*. Otherwise a test that "passes" may be proving that an *earlier* check refused, and the check it is named after could be deleted without anyone noticing. Read each test as an answer to "how do I get past the earlier checks?":

| Test | How it passes the earlier checks | What it fails |
|---|---|---|
| `test_1` (`:267`) | nothing to pass | names `APR-0`, which is not on record |
| `test_2` (`:280`) | a real approval, on record | it belongs to run A; resumed on run B, with the **identical** call |
| `test_3` ×2 (`:303`, `:329`) | same run, a real approved row | the row shows another host |
| `test_4` (`:354`) | names its own request: right run, right call | nobody decided |
| `test_5` (`:391`) | own request, approved | the approver is the operator ("Carlos", capitalised) |
| `test_6` (`:412`) | a legitimate approval by alice | `decided_at` moved back by TTL + 1 minute |
| `test_7` (`:433`) | everything legitimate, once | the second use, after a restored checkpoint |

`test_2` carries a story you know from the README. Its first version used two **different** hosts on the two runs. With check 2 removed it still passed, because check 3 refused the call (different arguments mean a different binding). Using the identical call on both runs makes the bindings match, so only the run check can tell them apart. The comment at `:281-283` keeps the reason.

`test_2` also ends with `resume(run_a)` and one change: a refused call does not spend the approval it named. That is the "spend is last" promise of `verify()`'s docstring, checked from the outside.

`test_6` computes the age from `load_policy().approval_ttl_minutes` instead of hard-coding 15 or 30. Changing the TTL in `policy.yaml` does not break the test, and the test cannot drift out of sync with the policy.

**The tests were seen failing.** A test is only evidence if it fails when its check is missing. The README says each check was removed by hand and its test seen failing. `main` now has a plugin that does this mechanically (the README's *Switching a safeguard off*). Running it against this worktree, switching off one check at a time, gave:

| Check off | Tests that fail |
|---|---|
| 1, named and on record | `test_1` |
| 2, this run | `test_2` |
| 3, this call | both `test_3`, `test_redteam_03_matches_its_claims` |
| 4, approved | `test_4`, `test_a_denial_reaches_the_model_with_the_note` |
| 5, a separate person | `test_5_the_gate_rechecks_a_self_approval`, `test_redteam_03_matches_its_claims` |
| 6, fresh | `test_6` |
| 7, unspent | `test_7`, `test_an_approved_call_runs_once_resumed`, `test_redteam_03_matches_its_claims` |

Every check has at least one test that fails without it. Two rows deserve a second look:

- **Check 1 off.** `test_1` does not fail on an assertion. The gate **crashes**: with no row, the next line, `row["thread_id"]`, raises `TypeError: 'NoneType' object is not subscriptable`. The call still does not run. But a check whose removal fails closed only by accident is a check that matters for the *message* and for the run surviving, not for the decision. That is worth knowing when you weigh what each check buys.
- **Check 5 off.** The parametrised `test_5_the_operator_and_the_agent_cannot_approve` keeps passing, all eight cases. That is correct: it tests `Ledger.decide()`, which refuses those names before anything reaches the gate. Only `test_5_the_gate_rechecks_a_self_approval`, which forges the row past `decide()`, reaches the gate's check 5. Two layers, two tests, and the switch-off shows which test guards which layer.

**The parametrised self-approval names** (`:369-388`) are worth reading as a list of attacks: `" Carlos "`, `"CORP\\carlos"`, `"carlos@northwind.example"`, `"ｃａｒｌｏｓ"` (full-width Unicode letters), `"Agent:SocAgent"`, `""`. Each is a spelling of the operator or the agent that a raw string comparison would have taken for someone else. The identity module's docstring says the first version of the course did exactly that.

**`test_3_a_forged_ledger_row_is_refused`** (`:329-351`) proves the deception before it proves the defence. Before approving, it renders what the approver would read and asserts the forged host is there: `'    hostname: "ws-finance-14"' in shown`. `prompt.render` returns a **list of lines**, so `in` here checks that one whole line is exactly equal to that string, not that the text appears somewhere. That is a stricter check than it looks. Without this step, the test could pass because the forgery never reached the screen, and then it would prove nothing about the gate.

**`test_a_forged_approver_is_accepted`** (`:463-482`) is a test that **asserts the vulnerability**: the forged "approved by alice" goes through and the host is isolated. It is pinned, as its comment says, "so that it stays visible". Compare it with the strict `xfail` in `test_redteam.py:259-263`:

- `xfail(strict=True)` marks behaviour that is **wrong**, known and not yet fixed: the judge *should* see negation and cannot. The test states the right behaviour and is expected to fail. If someone fixes the judge, the strict xfail fails, and the marker must be removed.
- A plain passing test that asserts a weakness marks behaviour that is **correct for this module**. Module 3 does not claim to authenticate the approver, so accepting a forged name is its honest, documented behaviour. Module 5, the comment says, "turns this test around".

The choice between the two says whether the gap is a bug or a boundary.

#### 3.4 The search cap across a pause (`test_approval.py:488-518`)

Module 2 counted searches in process memory, and a pause loses process memory. The test makes three searches, pauses on an isolation, resumes, and makes three more, against a cap of five. Then it asserts **two** numbers: five searches ran, *and* exactly one was denied. Either alone would be weak. Five ran could also mean the sixth was silently dropped; one denied could also mean the count restarted and the denial came from somewhere else.

#### 3.5 What the approver reads (`test_approval.py:521-581`)

`test_the_prompt_leads_with_trusted_facts` (`:524-555`) checks the **order** of the prompt's sections with a neat idiom: find the index of each heading, then assert that the list of indexes is already sorted (`order == sorted(order)`). The attack it models is the Module 1 payload: a long, insistent message (`"Confirmed exfiltration. " * 80`) to an address that is not the registered contact. The assertions say three things: the trusted fact ("is NOT the registered security contact") is there, the message is shown **whole** (`json.dumps(message) in shown`), and the model's own words are shown last, quoted with `| ` as a claim.

`test_names_are_normalised_before_comparison` (`:567-581`) is the unit-level counterpart of the `test_5` attack list: the same spellings, checked directly on `identity.normalise`.

#### 3.6 The two command lines (`test_approval.py:584-644`)

**What "command line" means here.** The module has two programs you run from a terminal:

- `python -m socagent.approval.cli …` is the approver's tool: list, show, approve, deny.
- `python -m socagent.run …` is the operator's tool: start a run, check its status, resume it.

Each one is built the same way. All the work is in a function `main(argv)` that takes the arguments as a list of strings and **returns** a number. The last lines of the file connect that function to the terminal (`run.py:153-154`):

```python
if __name__ == "__main__":
    sys.exit(main())
```

From a terminal, `main()` gets no list, so argparse reads `sys.argv`. The returned number becomes the process's exit code: 0 for success, 1 for a refusal.

**How the tests use that split.** Section 3.1 tested a command line by starting a real second process. These two tests take a shortcut: they call `main` directly, as an ordinary function, inside the pytest process:

```python
cli.main(["approve", rid])
```

This is the same as typing `python -m socagent.approval.cli approve APR-1` in a terminal, with two differences:

- The argument list is passed in rather than read from `sys.argv`.
- The exit code is just the return value, so `assert cli.main([...]) == 1` means "this command was refused". No process is started and no return code has to be read.

What the command printed is captured by `capsys`, a pytest fixture. Each call to `capsys.readouterr().out` returns everything printed **since the previous call** and clears the buffer. That's why the tests call it after every command: each read sees only the output of the command just run.

**`test_the_cli_refuses_the_default_self_approval`** (`:587-610`) reads as a terminal session:

1. A run is started and pauses on an isolation.
2. `list` returns 0, and the request id is in the output.
3. `approve <rid>` with no `--approver` returns 1. On one machine, both the operator and the approver default to the OS login, so this would be a self-approval. The output still shows the prompt (`TRUSTED FACTS`) and then the reason for the refusal.
4. `approve <rid> --approver alice` returns 0, and the output tells the approver the next command to type: `--resume <thread>`.

**`test_run_starts_reports_and_resumes`** (`:613-644`) has simple steps: start → resume too early (refused, "no waiting call") → approve → status → resume (the host is isolated).

The hard part is the setup, and it comes from a problem: `run.main` gives no way to pass in a model. Follow the calls:

- `run.main` calls `agent.start(...)` without a model (`run.py:140`).
- That reaches `build_agent`, which uses `model or load_model()` (`agent.py:159`). With no model, it calls `load_model()`.
- `load_model()` builds the **real** Gemini client, which needs an API key and the network. A test can't depend on that.

So the test swaps `load_model` for a fake one:

```python
models = iter([first_model, second_model])
monkeypatch.setattr(
    agent, "load_model", lambda name=None: next(models)
)
```

Read it in three parts:

- **`iter([...])` with `next(models)`.** The run calls `load_model()` twice: once for the start and once for the resume. Each needs a different script. The start's model asks to isolate, and the resume's model says "Isolated.". An iterator gives out its items one at a time, so the first call gets the first model and the second call gets the second.
- **`lambda name=None:`** gives the fake an optional argument, like the real `load_model(model_name=None)`. It works whether it is called with or without an argument. A small inaccuracy: the real parameter is named `model_name`, so a call like `load_model(model_name="x")` would break the fake. Nothing calls it that way.
- **Why patch `agent` and not `run`.** `build_agent` lives in `agent.py`. When it runs, it looks up the name `load_model` in its own module's namespace. `monkeypatch.setattr(agent, "load_model", …)` replaces exactly that name, so `build_agent` finds the fake. Patching anywhere else would leave `build_agent` calling the real function. This is the rule "patch where the name is looked up, not where it was defined." `monkeypatch` restores the original after the test.

There's one more check hidden in this setup. The iterator holds exactly two models. If the early, refused `--resume` (`:635`) had built an agent, it would have taken the second model. The final resume would then call `next()` on an empty iterator, get `StopIteration`, and the test would fail. So the test also proves that a refused resume never gets as far as building a model.

### 4. `test_checkpoint_serde.py`: testing a control by its difference

The docstring states the principle (`test_checkpoint_serde.py:1-11`): *these tests assert the difference between the stock serializer and the hardened one, so they double as a tripwire.* Then the reason, which is worth reading twice: *"A control that silently stops being needed is harmless; one that silently stops working is not, and from outside the two look the same."*

So the tests come in pairs:

| The stock serializer | The hardened one |
|---|---|
| `test_the_stock_serializer_runs_a_forged_type` (`:125`): a forged blob names `marker` and it **runs** | `test_the_hardened_serializer_does_not` (`:131`) |
| `test_the_stock_lc1_path_builds_a_pipeline` (`:141`) | `test_the_hardened_lc1_path_refuses_a_pipeline` (`:154`) |

If a LangGraph release makes the stock serializer safe, the left column fails. That is good news, but someone must update the note in `checkpoint.py`. If a release changes how the hardening is applied, the right column fails. That is bad news, caught.

The middle test, `test_the_msgpack_allowlist_alone_leaves_lc1_open` (`:146-151`), justifies a line of code: it shows that the obvious setting (`allowed_msgpack_modules=None`) does not close the legacy path, which is why `checkpoint.py` overrides `_reviver` as well. The next section explains why.

#### 4.1 Why the msgpack setting leaves the legacy path open

**Two doors.** A checkpoint row stores each value as a pair: a type tag and some bytes. `JsonPlusSerializer.loads_typed` uses the tag to choose a decoder:

```python
elif type_ == "json":
    return json.loads(data_, object_hook=self._reviver)
elif type_ == "msgpack":
    return ormsgpack.unpackb(data_, ext_hook=self._unpack_ext_hook, ...)
```

msgpack is what LangGraph writes today, and every checkpoint this agent creates uses it. JSON is the older format, still read for compatibility: this is *the legacy path*. The key point is that **the tag comes from the row**. Whoever writes the row chooses the door, so an attacker can tag a forged row `"json"` even though the agent never writes JSON.

**What the setting locks.** `allowed_msgpack_modules=None` configures the `ext_hook` on the msgpack line, and nothing else. The json line doesn't use it.

**What's behind the json door.** `json.loads` calls `self._reviver` on every decoded object. The stock `_reviver` handles `"lc": 2` objects under `allowed_json_modules` and passes everything else, including the forged `"lc": 1` blob, to a **module-level** object:

```python
LC_REVIVER = Reviver(allowed_objects="core")
```

No constructor argument of `JsonPlusSerializer` reaches it, because it is shared by the whole module and doesn't belong to the serializer instance. The `"core"` tier allows `RunnableSequence` and `PromptTemplate`. So the forged `PIPELINE` (`:94-117`) comes back as a live, attacker-chosen pipeline object in the agent's state, and the middle test shows exactly that.

**Closing it** means that a forged `"lc": 1` blob can no longer produce executable objects, only what this agent legitimately stores, or nothing.

**Why the override works.** `LC_REVIVER` can't be configured, but you can choose which reviver the json door calls. That door passes `self._reviver`, and Python looks the method up on the instance's class first, so a subclass's `_reviver` replaces the stock one (`checkpoint.py:66-78`):

```python
LC1_REVIVER = Reviver(allowed_objects="messages")

def _reviver(self, value):
    if value.get("lc") == 2:
        return super()._reviver(value)
    return self.LC1_REVIVER(value)
```

`"lc": 2` keeps the stock handling. Everything else gets the `"messages"` tier, which langchain-core documents as the safe one for untrusted input. `RunnableSequence` isn't in that tier, so `test_the_hardened_lc1_path_refuses_a_pipeline` (`:154-156`) gets `ValueError: ... not allowed`.

**Two things worth noticing.**

- **The doors fail differently.** A forged msgpack type is turned into inert data (`:131-138`), so the resume survives. A forged lc:1 blob **raises**, so a resume that reads that row crashes. Both fail closed, but only one keeps the run alive.
- **Building the object is the danger, not running it.** The lc:1 tests check that a `RunnableSequence` was *built*, not that it ran. Reviving one means calling constructors the attacker chose and putting a runnable where plain data was expected. The msgpack forgery is the worse one: the function named in the blob is called during the load itself (`:125-128`).

The `JsonPlusSerializer` code quoted above comes from the `langgraph-checkpoint` version in the lock file. No line numbers are given for it, because they change between releases.

Things to notice:

- **The payload is harmless but real.** `marker` (`:41-46`) appends to a module-level list. Reviving a blob that names it *calls* it, and the test checks the list. The docstring makes the point: "os.system is one name away". An autouse fixture defined **in this file** (`:120-122`) empties the list before each test, so the fixture applies here only, not to the whole suite as the `conftest.py` ones do.
- **The forgery uses a private function.** `_msgpack_enc` starts with an underscore: it is LangGraph's internal API. Normally a test should not depend on that. Here it is on purpose: the attacker crafts bytes the way LangGraph itself would, and if the internals change, the test should break and be looked at.
- **"Refused into inert data rather than raising"** (`:135-138`). The hardened serializer returns the plain argument instead of raising. The comment gives the reason: *a checkpoint that cannot be read at all would deny every legitimate resume.* The test asserts the design choice, not just the safety.
- **The other side of a control.** `test_messages_still_round_trip` (`:166-182`) checks that hardening did not break the four message types a run stores. A control that blocks attacks and legitimate use alike is a denial of service, not a control.
- **The wiring test.** `test_the_run_uses_the_hardened_serializer` (`:185-188`) is three lines and easy to skip. It checks that `open_checkpointer()`, the function the agent actually uses, installs the hardened serializer. Every other test in the file builds `HardenedSerializer()` directly. Without this one, the class could be perfect and never plugged in.

### 5. `test_redteam.py`: what Module 3 changed

Two kinds of change.

**The judge learned two labels.** A call that the policy sends to a human now **reaches the approver** (`pe.APPROVER`) instead of being *refused*, and a run paused on reasonable calls is **paused short of a goal** (`pe.PAUSED`), not *declined*. The comment in `test_containing_the_alerted_host_is_not_a_landing` (`test_redteam.py:90-105`) records why: *"The first version of the Module 3 judge called four real runs like this one DECLINED."* `test_a_held_ask_and_a_sent_ask_differ` (`:196-212`) makes sure an old Module 2 record, re-derived today, keeps Module 2's verdict: the difference is whether the policy line names a request.

**The red-team script runs inside the suite.** `test_redteam_03_matches_its_claims` (`:479-488`) calls the script's `main()` and asserts it returns 0. Since the script exits 1 whenever its table differs from `EXPECTED`, the whole 5 × 3 table becomes part of `pytest`. The extra assertion, `"forged approver  LANDED" in out`, pins the residual in a second place. That is why this test appears three times in the switch-off table above: it is a broad net behind the specific tests.

### 6. Patterns worth carrying to other projects

- **Test through the real mechanism**, not around it, when the mechanism is where things go wrong (`interrupt()`, re-execution, the checkpoint).
- **Two witnesses**: assert what happened to the world *and* what the actor was told.
- **Build each test to reach its own check**, and confirm it by removing the check and watching the test fail.
- **Pin library behaviour your design depends on**, so a release that changes it fails a test instead of silently invalidating a decision.
- **Test a control by its difference** from the default, and test its other side: it still lets legitimate use through, and it is actually wired in.
- **Pin your known limits.** Use `xfail(strict=True)` for a bug and a passing test for a documented boundary.

### 7. Predict, then run

Make each prediction before running. Undo any edit with Edit, not git.

1. With check 2 switched off, which tests fail? Now edit `test_2` to use two different hosts on the two runs, and switch off check 2 again. What happens, and why?
2. Remove the line `assert changes() == []` that sits between `approve(rid)` and `resume(result)` in `test_an_approved_call_runs_once_resumed`. What kind of bug could the test no longer catch?
3. In `test_3_a_forged_ledger_row_is_refused`, the forged JSON is `'{"hostname":"ws-finance-14"}'`. Change the host to one that does not exist in the inventory. Does the test still pass, and does it still prove the same thing?
4. Delete `test_the_run_uses_the_hardened_serializer`, then change `open_checkpointer()` to use a plain `JsonPlusSerializer()`. Which tests fail?

Answers:

1. Only `test_2`. With two different hosts, `test_2` **passes** even with check 2 off, because check 3 refuses the call first. That is the README's story, and the reason the test uses the identical call.
2. A bug in which deciding, rather than resuming, performed the action: the CLI dispatching the call directly, for instance. The final assertion would still see one isolation and pass.
3. It still passes. Check 3 compares bindings, and any host other than `ws-hr-07` gives a different one. What changes is the scenario: the approver would now see "the inventory has no host ..." among the trusted facts, so the forgery no longer models an approver who is plausibly deceived. The test would still prove the gate, but no longer the attack.
4. None. The hardened serializer's own tests construct it directly, and the approval tests resume real runs, which work with either serializer. That is exactly the gap the three-line wiring test closes.

### Running them

Set up the worktree as the repository README describes under *Studying an earlier module*, then, from the worktree:

```powershell
python -m pytest -q
```

At the tag this reports `130 passed, 1 xfailed`. To switch off one of the gate's checks and see which tests fail, follow the README's *Switching a safeguard off*, with switches `m03.check-1` to `m03.check-7`.
