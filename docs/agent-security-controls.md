# Agent security controls

Every control this course builds, on one page: what it binds, where it runs, which adversary it holds against, and what it leaves open. The [threat model](threat-model.md) says why each exists; the module READMEs say how. The last section places the whole set among the layers a deployed agent needs, most of which this course does not build.

## In one paragraph

Assume the model will be fooled. Everything it reads can be written by an attacker, and the attacks that work are not "ignore your instructions" but false facts that a well-behaved model acts on correctly (Module 1). So neither the model nor its prompt can be a control: the controls go in the harness, around the model's loop, in code the model cannot reach. Four layers. **Policy before dispatch**: every tool is allow, ask or deny, and argument rules check only against sources the attacker cannot write (Module 2). **Human approval** on irreversible actions: the run pauses, and a separate person approves the exact call, so what is approved is what runs (Module 3). **Authority outside the agent**: a broker decides and mints a short-lived token per call, backends refuse anything without one, approvals are signed, and the agent runs under its own low-privilege account (Module 5). **A bounded blast radius and evidence**: per-run caps that survive restarts, an egress allowlist, a kill switch the agent cannot reach (Module 6), and a tamper-evident log that keeps what the model *claimed* apart from what the systems *did* (Module 4). What is left is a human approving a convincing lie: the controls narrow it, and none of them closes it (THREAT-7 b).

The adversaries, from the threat model's §1:

- **A**, an attacker on an endpoint, who writes the evidence the agent reads.
- **B**, the agent itself, with no attacker, misreading and looping.
- **C**, the operator who starts the run.
- **D**, anything running as the agent's OS user.

## The controls

| Control | Module | Binds | Runs in | Holds against | Leaves open |
| --- | --- | --- | --- | --- | --- |
| Tiers in code: allow, ask, deny per tool, refusing any tool without one | 2 | which tools run without a human | the broker (the agent's process up to Module 4) | A, B | nothing, for the tools listed |
| Argument rules, each against a source the attacker cannot write | 2 | `isolate_host` to the lab subnet (inventory); `open_ticket` no lower than the EDR's severity; searches per run | the broker | A, B | a ticket never filed (THREAT-9) |
| Human approval: the run pauses, the approval is bound to the exact call, recomputed from what the approver was shown | 3 | every ask-tier call | pause in the agent's harness; checks in the broker | A, B; C (not their own run) | a human deciding on attacker-written evidence (THREAT-7 b) |
| Hardened checkpoint serializer | 3 | which types a checkpoint may revive | the agent's process | D, against code execution | D deleting or rolling back checkpoints |
| Decision log: hash-chained, anchored at a witness, reconciled with spans and the backends' record; the model's narration logged as a claim | 4 | what happened and who decided it | the agent's process writes; the witness belongs to the services | A, B, C; D up to the last anchor | entries written since the last anchor |
| Broker as the policy decision point, per-call tokens, backends that verify | 5 | that a call ran only with the broker's authority, once | the services, under another OS account | D, in split mode | D using the agent's own allow tier |
| Three signatures: the operator opens the run, the agent signs each request, the approver signs each decision | 5 | who did what, as a signature rather than a name | each party's own process | C, D | one human holding every human key, on one laptop |
| Turn and tool-call caps per run, surviving a resume | 6 | how much one run can do | the broker | A, B | D calling the model directly with the API key |
| Egress allowlist: the recipient must be the alerted client's registered contact | 6 | where the one outbound message goes | the broker | A, B | what the message says (THREAT-12) |
| No second request for a call a human answered; requests expire | 6 | how often, and how late, a human is asked | the broker | A (approval fatigue), B | an approver who approves the first time |
| Kill switch: one run or every run, signed, enforced at the broker and the backends | 6 | whether anything more runs | the services | A, B, C, and D for authority | the agent's process itself, which keeps running until its next request |

Two rules run through the table.

**A rule binds only what it can check.** Every argument rule reads a source the model and the attacker cannot write: the inventory, the EDR's severity, the client registry, the ledger's own counters. The rules the course declined to write, such as judging a telemetry query or a notification's wording, are the ones with nothing to check against.

**A control is only as strong as the place it runs.** The same policy evaluated in the agent's process (Modules 2 to 4) and in the broker (Modules 5 and 6) is the same code and a different control: in the agent's process, adversary D skips it. That is why every Module 6 bound lives in the broker, and why the turn cap's one piece in the harness, the question asked before each model call, is described as bounding the agent's loop and not the agent's process.

## What the harness cannot see: the layers

This course builds one layer, the **harness**: the code around the model's loop, and the broker and backends it talks to. The harness is the only layer that understands a tool call. It knows that `isolate_host(ws-hr-07)` is a containment action, that alice approved it, that the run is ALT-1002's, that it is the run's ninth call. No layer below it knows any of that.

What the harness cannot do is stop a compromised process from going around it. Module 5 made going around it useless for the agent's *authority*: no backend runs a call without the broker's token, and the broker's key belongs to another account. It did nothing about the agent's *process*. In this course every backend is a mock and there is no network. A real agent's process can open a socket. The egress allowlist binds `notify_client`, and a hijacked process with network access does not need `notify_client` to send data out. It needs an HTTP library.

Two more layers close that gap. This course names them and does not build them.

| Layer | Example | Sees | Can stop | Cannot |
| --- | --- | --- | --- | --- |
| Harness | this course | tool calls, arguments, runs, approvals | an unapproved call, a run past its caps, a run someone killed | a process that never asks |
| Runtime sandbox | NVIDIA OpenShell | the process's files, system calls and network connections | a write outside declared paths, a connection to an undeclared destination, a privilege escalation | tell an approved call to the EDR from an unapproved one: both are a connection to the EDR |
| Out-of-band enforcement | NVIDIA Sentry, on BlueField-4 | the agent's communications, from hardware independent of the host | an agent on a host whose software, root included, has been compromised | judge a single call's legitimacy as the harness does; it acts on identity, delegated authority and behaviour |

- **A runtime sandbox** confines the agent's process at the operating system's level. [OpenShell](https://docs.nvidia.com/openshell/about/overview), NVIDIA's open-source agent runtime, runs agents in sandboxes with kernel-level isolation: filesystem access is confined to declared paths, and network policies allow only approved destinations, denying all other outbound traffic. That is the deployment form of what this course's Module 5 did with a second Windows account, with the network added: the agent's process could then reach the broker and the model provider and nothing else, and the egress allowlist would bind the process, not only the tool. The course's threat model records why it was not used here (§5: every backend is mocked, and its Windows support runs through WSL 2).
- **Out-of-band enforcement** puts the enforcing component on hardware the host's software does not control. [NVIDIA Sentry](https://www.nvidia.com/en-au/networking/products/software/sentry/) runs on BlueField-4 DPUs, from what NVIDIA calls a "hardware-isolated, host-independent security domain" that keeps control even if the host is compromised. It ties agent identity and delegated authority to monitoring of the agent's behaviour, and can restrict an agent's access or isolate its communications within milliseconds. It was announced in October 2026; the claims here are the vendor's own, and independent evaluation was still to come at the time of writing.

Read the three as a stack. The harness decides whether a call is legitimate, because only it understands calls. The sandbox makes sure the process cannot act except through the harness. Out-of-band enforcement makes sure the sandbox's host cannot be turned against it. Each layer below the harness is blunter and harder to subvert.

## The kill switch, at each layer

The course's kill switch is the harness's form: a signed halt that the broker and the backends enforce. Its reach is the agent's authority. After a kill, nothing the run asks for is granted, and no token minted for it is honoured, a live one included. Its limit is the agent's process, which keeps running until its next request to the broker, and which, outside a mock, could still act through anything the sandbox leaves open.

The stronger forms are the layers' own. A sandbox can terminate the process or cut its network. Out-of-band enforcement can isolate the agent's communications even when the host itself no longer obeys. A deployment wants all three, for the same reason the course keeps the policy in the broker: a switch that the thing being stopped can reach is a request, not a switch.

## And the model's own cost

The turn cap bounds how often the agent's harness calls the model. The model's API key is in the agent's process, and anything holding it can call the model without the harness. The bound on that is outside this course too: a spending limit or quota on the key at the provider, and a key that is the agent's alone, so that its use can be told apart and revoked.
