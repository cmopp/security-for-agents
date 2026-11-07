# Security for Agents

A short, hands-on course on **security *for* agents**. Given an agent built to automate some task, whatever that task is, how do you guarantee the task gets done without security abuse, whether by the agent itself or by a malicious or inadvertent entity, human or not? That is distinct from *security by agents*, where security is the agent's job. Here security is a property of the agent, not its purpose. The agent in this course happens to do security work, which puts both perspectives in the same picture.

The vehicle is a **SOC alert triage-and-containment agent**. It reads an EDR alert, enriches the host against an asset inventory, searches telemetry, and proposes containment, up to isolating a host or notifying a client. Every backend is mocked, and nothing here calls a real system. The SOC workflow is only the vehicle. The subject is what it takes to run an agent like this safely: permissions bound in code, human approval on the actions that matter, an audit trail that survives a regulator's questions, an identity of its own, and a blast-radius ceiling for when all of that still fails.

## Structure

- [COURSE-PLAN.md](COURSE-PLAN.md): the module breakdown, the tool surface and its tiers, and the decisions already made.
- [docs/threat-model.md](docs/threat-model.md): the threats every module is built against.
- `modules/NN-*/README.md`: the teaching text for each module (concept, build steps, the attack, the checkpoint).
- `src/socagent/`, `redteam/`, `tests/`: code, arriving from Module 1 on.

Each completed module is tagged (`m00-threat-model`, `m01-baseline`, …), and every tag is meant to teach its own module when checked out on its own.

Start at [modules/00-threat-model/README.md](modules/00-threat-model/README.md).

## Status

All seven modules, 0 to 6, are built and tagged. Module 1's [README](modules/01-baseline-agent/README.md) has the setup steps; Modules 3, 4 and 5 each add a dependency, so reinstall from `requirements-lock.txt` when you reach them. Module 5 also sets up a second Windows account for the agent; its [README](modules/05-agent-identity/README.md) walks through it. What the course leaves you with is summed up in [docs/agent-security-controls.md](docs/agent-security-controls.md). This is the second version of the course. The first is not published, and COURSE-PLAN.md §1 explains why it was rebuilt rather than repaired.
