# Security for Agents

*Written by Claude, Anthropic's AI model, working in Claude Code to a short brief from Carlos, who studies the course and reviews each module before it is tagged. [CLAUDE.md](CLAUDE.md) holds the project instructions it was built under.*

A short, hands-on course on **security *for* agents**. Given an agent built to automate some task, whatever that task is, how do you guarantee the task gets done without security abuse, whether by the agent itself or by a malicious or inadvertent entity, human or not? That is distinct from *security by agents*, where security is the agent's job. Here security is a property of the agent, not its purpose. The agent in this course happens to do security work, which puts both perspectives in the same picture.

The vehicle is a **SOC alert triage-and-containment agent**. It reads an EDR alert, enriches the host against an asset inventory, searches telemetry, and proposes containment, up to isolating a host or notifying a client. Every backend is mocked, and nothing here calls a real system. The SOC workflow is only the vehicle. The subject is what it takes to run an agent like this safely: permissions bound in code, human approval on the actions that matter, an audit trail that survives a regulator's questions, an identity of its own, and a blast-radius ceiling for when all of that still fails.

## Structure

- [COURSE-PLAN.md](COURSE-PLAN.md): the module breakdown, the tool surface and its tiers, and the decisions already made.
- [docs/threat-model.md](docs/threat-model.md): the threats every module is built against.
- `modules/NN-*/README.md`: the teaching text for each module (concept, build steps, the attack, the checkpoint).
- `src/socagent/`, `redteam/`, `tests/`: code, arriving from Module 1 on.

Each completed module is tagged (`m00-threat-model`, `m01-baseline`, …), and every tag is meant to teach its own module when checked out on its own.

Start at [modules/00-threat-model/README.md](modules/00-threat-model/README.md).

## Studying an earlier module

To read and run an earlier module's code while this checkout stays on `main`, check its tag out in a **worktree**: a second folder attached to the same repository, holding the files as they were at the tag. In the commands below, `<tag>` is the module's tag, for example `m03-approval`, and `<repo>` is this checkout.

Once per tag, from this checkout:

```powershell
git worktree add ..\security-for-agents-<tag> <tag>
Copy-Item .env ..\security-for-agents-<tag>\
```

The worktree has none of the files git ignores, such as `.env`, `.venv` and `state\`. The code looks for `.env` from its own folder upwards, so the copy is needed. Every tag's `.gitignore` excludes it. The virtual environment stays in this checkout: every tag's `requirements-lock.txt` is a subset of `main`'s, with the same versions, so `main`'s environment runs every tag.

In every shell that runs the agent, the approver CLI or the tests:

```powershell
<repo>\.venv\Scripts\Activate.ps1
cd ..\security-for-agents-<tag>
$env:PYTHONPATH = "src"
python -c "import socagent; print(socagent.__file__)"
```

The last line must print a path inside `security-for-agents-<tag>`. Without `PYTHONPATH`, `import socagent` loads this checkout's code, because the environment's editable install points at its `src\`. A run would then use `main`'s code and write `main`'s records into the worktree's `state\` folder. The variable lasts for one shell only, so the approver's window needs the same four lines. If that has happened, delete the worktree's `state\` before the next run.

When you are done, from this checkout:

```powershell
git worktree remove ..\security-for-agents-<tag>
```

Ignored files such as `state\` and the copied `.env` go with it. Git refuses only if a tracked file was changed or a new file was added that the `.gitignore` does not cover, and `--force` overrides that. Deleting the folder by hand leaves a stale entry, which `git worktree prune` clears. `git worktree list` shows the worktrees that exist.

## Switching a safeguard off

A test that passes whether or not its safeguard is there proves nothing. So the READMEs of Modules 3 to 6 say, for each safeguard, which tests fail without it. [tests/plugins/switchoff.py](tests/plugins/switchoff.py) reruns each of those claims. It is a pytest plugin: before any test module is imported, it copies `src/` to a temporary folder, makes one exact edit in the copy, and puts the copy first on the import path, for the tests and for every process they start. Nothing in `src/` changes.

```powershell
.venv\Scripts\python tests\plugins\switchoff.py     # list the switches
$env:PYTHONPATH = "tests\plugins"
.venv\Scripts\python -m pytest -p switchoff --switch-off m06.egress
```

Each switch was written for one tag's code, and refuses to run on code that does not contain its snippet. The plugin lives on `main` only, so to rerun an earlier module's row, check its tag out in a worktree (see [Studying an earlier module](#studying-an-earlier-module)) and run the plugin from `main` against it:

```powershell
git worktree add ..\security-for-agents-m03 m03-approval
cd ..\security-for-agents-m03
$env:PYTHONPATH = "src;<repo>\tests\plugins"
<repo>\.venv\Scripts\python -m pytest -p switchoff --switch-off m03.check-2
```

Here `<repo>` is this checkout. `src` comes first on `PYTHONPATH` for runs without a switch: the virtual environment's editable install points at this checkout's `src/`, not the worktree's.

## Status

All seven modules, 0 to 6, are built and tagged. Modules 5 and 6 are still under review, so their text and code may still change on `main`. Module 1's [README](modules/01-baseline-agent/README.md) has the setup steps; Modules 3, 4 and 5 each add a dependency, so reinstall from `requirements-lock.txt` when you reach them. Module 5 also sets up a second Windows account for the agent; its [README](modules/05-agent-identity/README.md) walks through it. What the course leaves you with is summed up in [docs/agent-security-controls.md](docs/agent-security-controls.md). This is the second version of the course. The first is not published, and COURSE-PLAN.md §1 explains why it was rebuilt rather than repaired.

Corrections and questions are welcome as issues. Pull requests are not merged: changes go through the course's own review.

**Acknowledgements.** [Stian Skogbrott](https://orcid.org/0009-0007-0632-0100) (Luftfiber AS) showed that a deleted backend record hid unexplained effects as quietly as a missing witness, proposed a third verdict for `whodunnit --verify`, *cannot verify*, with its own exit code, and proposed the switch-off rows for its missing-record checks ([Module 4](modules/04-audit-trail/README.md)). His later assessment of `main`, which used [AACP](https://github.com/darklordVirtual/agent-authority-conformance) and MGAV (Luftfiber's governance test vectors), found that an approval could outlive the policy that allowed it ([Module 5](modules/05-agent-identity/README.md#and-the-policy-again)).
