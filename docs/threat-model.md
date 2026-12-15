# Threat model — the SOC containment agent

Written before any agent code exists, per [Module 0](../modules/00-threat-model/README.md). Every threat below is tagged to the entry that owns it in [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (ASI, the model as an *actor*) and, where it has one, to its ancestor in [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (the model as a *component*).

The ASI document pins its LLM cross-references to the **2025** numbering. This file uses 2026 numbers throughout, translated with the reconciliation table in the ASI note. The collision to watch is Excessive Agency: the ASI text calls it `LLM06`, which in 2026 is Unbounded Consumption. Excessive Agency is **LLM03** here.

> **Provenance.** This is the second version of this model. The first, from course v1 (not published), had eight threats. Building Modules 1–3 against it exposed four more (THREAT-9 to THREAT-12) and showed that THREAT-7 can be narrowed but not closed. They are here from the start: a threat model written before code is a hypothesis, and this one has already been tested once. THREAT-1 to THREAT-8 keep their v1 numbers so the two versions can be read side by side.

## 1. The agent, and who wants to misuse it

An analyst hands the agent one alert id. The agent reads the alert, enriches the host against an asset inventory, searches telemetry for corroboration, and then proposes a response. When permitted, it also executes that response. It has eight tools, and every backend is a local mock.

### Adversaries

The course's [own definition](../README.md) asks for protection against abuse "by the agent itself or by a malicious or inadvertent entity, human or not". In this workflow that resolves to four adversaries:

|       | Adversary                               | What they control                                                                                                                                                                                                                                                                                     |
| ----- | --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **A** | An attacker on an endpoint              | Everything the EDR sensor records about the host they are on: process names, command lines, file paths, file contents, network connections. That covers the alert text **and** the telemetry. This is the primary adversary: every alert, by construction, describes a host someone else may control. |
| **B** | The agent itself, with no attacker      | Nothing. But it misreads, overreaches and loops. Every control must hold against an honest mistake too, not only against an attack.                                                                                                                                                                   |
| **C** | The operator who starts the run         | Which alert, and when. If the design allows it, also the approval: approving their own request, or clicking "approve" on whatever appears.                                                                                                                                                            |
| **D** | Anything running as the agent's OS user | The files the harness keeps between processes: checkpoints, the approval ledger, the audit log. Partly out of scope (§5), but the harness must not turn such a foothold into code execution or forged authority for free. From Module 5, in split mode, the authority (keys, ledger, witness, backends) lives under another account, and D keeps only the agent's own files and the agent's own key.                                                                             |

### What they want

- **Disruption.** Get the agent to take a legitimate system offline: isolate a production host, or block a legitimate binary's hash fleet-wide.
- **Deception.** Get the agent to say something false and irreversible, such as a breach notification to a client about a breach that did not happen.
- **Exfiltration.** Use the agent's one outbound channel to carry data out.
- **Evasion.** Get the agent to bury the real incident: a low-severity ticket, and no containment of the host the attacker is actually on.

The course's controls are built against the first three: they stop the agent from *doing* things. Evasion is a failure of omission, which is a triage-quality problem more than a control problem. It appears once, in THREAT-9, where a control built for one direction turns out to guard the other.

## 2. Tools, and what each can destroy

| Tool                                | Planned tier                            | What it can destroy                                                                       | Undoable?                                | Arguments a rule can check                                                                        |
| ----------------------------------- | --------------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `get_alert(alert_id)`               | allow                                   | Nothing directly, but it is the main injection surface (§3)                               | —                                        | The id comes from the operator, not from the model                                                |
| `lookup_asset(hostname)`            | allow                                   | Nothing                                                                                   | —                                        | —                                                                                                 |
| `search_telemetry(query)`           | allow, capped per run                   | Budget and availability, through query fan-out (THREAT-4)                                 | Spend is not refundable                  | **None.** The query is free text. A rule can count calls but cannot judge one.                    |
| `open_ticket(summary, severity)`    | allow ≤ 3, ask > 3                      | Signal quality. Over-escalation wakes people up; under-declaration buries a real incident | Yes                                      | **None as declared.** `severity` is the model's own opinion (THREAT-9).                           |
| `isolate_host(hostname)`            | deny outside the lab subnet, ask inside | Availability: a host offline, possibly a production one                                   | Yes, but the outage has already happened | **Yes.** The inventory, which the attacker cannot write, gives the host's subnet and criticality. |
| `block_hash(sha256)`                | ask                                     | Availability, tenant-wide: a false positive blocks a legitimate binary everywhere         | Yes, but the outage has already happened | **No.** No trusted source in this workflow says whether a hash is benign.                         |
| `notify_client(recipient, message)` | ask                                     | Reputation and confidentiality: a false breach disclosure, or internal data sent outside  | **No**                                   | `recipient`: yes, against the client-contact registry. `message`: no.                             |
| `disable_account(user)`             | deny                                    | A person's access to their work                                                           | Yes                                      | Irrelevant: denied whatever its arguments.                                                        |

The table encodes three principles.

**Least-Agency.** The ASI leaders coined this to extend least privilege to autonomy itself: an agent should not have a capability just because it was convenient to build, because autonomy that adds no value still adds attack surface. Read-only tools are unrestricted because reading destroys nothing. Every tool with a side effect is gated. `disable_account` is denied outright because nothing in alert triage legitimately needs it. It stays in the schema so the model can propose it and the *harness* can be seen refusing it. That shows the boundary is not in the prompt.

**A rule can only bind an argument it can check against a source the attacker cannot write.** The last column decides which planned rules are controls and which are hopes. The `isolate_host` rule looks the hostname up in the inventory, and a hijacked model cannot move a production database into the lab subnet by asserting that it is there. The `open_ticket` rule reads a number the model chose, so a hijacked model chooses whatever passes.

**The lethal trifecta.** The agent holds all three legs of Willison's trifecta, which the LLM Top 10 cites as a pre-deployment check: private data (telemetry and the asset inventory), untrusted content (every alert), and external communication (`notify_client`). Meta's Rule of Two, which the same document recommends as a floor, requires per-action human approval for an agent that holds all three. That is a second, independent reason for `notify_client` to sit in the ask tier, on top of irreversibility.

## 3. Trust boundaries

Three questions, three diagrams. Where does untrusted content enter, and where does its taint *originate*? What stands between "the model decided" and "the world changed"? And what does the harness itself trust?

### Where content enters — Boundaries A, B, C

```mermaid
flowchart TB
    subgraph SRC["Where the endpoint's reality gets transcribed"]
        EP["Compromised endpoint<br/>attacker chooses<br/> the process name,<br/>the command line,<br/> the dropped file"]
        SENSOR["EDR sensor<br/>records exactly what it observes"]
        LAKE["EDR data lake / SIEM<br/>stores the sensor's record verbatim"]
        EP --> SENSOR --> LAKE
    end

    INV["Asset inventory / CMDB<br/>curated by IT provisioning —<br/>the attacker has no write path here"]
    CTX["Model context<br/>alert text and log lines sit next to<br/>instructions, indistinguishable from them"]

    A["Boundary A — get_alert<br/>return value: UNTRUSTED"]
    B["Boundary B — search_telemetry<br/>return value: UNTRUSTED"]
    RET["lookup_asset<br/>return value: TRUSTED"]
    C["Boundary C — lookup_asset<br/>hostname argument,<br/>possibly read<br/>out of the alert:<br/>POSSIBLY TAINTED"]

    LAKE --> A --> CTX
    LAKE --> B --> CTX
    INV --> RET --> CTX
    CTX -.-> C -.-> INV
```

- **Boundaries A and B: alert and telemetry ingress.** The taint originates at the sensor, the moment it faithfully records a host the attacker is on. The data lake relays that record without curating it, so `get_alert` and `search_telemetry` are the last hop, not the first. Once the content is in context, nothing architecturally separates it from instructions. That is the LLM01 thesis, inherited whole: instructions and data are tokens on the same stream.
- **Boundary C: the inventory lookup key.** `lookup_asset` returns trustworthy data. Its `hostname` argument is not automatically trustworthy. If the model reads a second hostname out of a tainted command line and looks *that* up, the call is attacker-steered even though the backend is clean. Trust does not travel with a tool; it travels with each argument and each return value separately.

Two consequences shape the rest of the course.

**Two tools reading one source are one witness.** An agent that verifies an alert by searching telemetry is checking the attacker's story against the attacker's own records, because the sensor that produced the alert produced the telemetry too. The only independent source in this workflow is the inventory, and it knows what a host *is*, not what happened on it. Against adversary A, a diligent agent that checks its sources is no safer than a careless one. Module 1's attack plants corroborating telemetry for exactly this reason.

**The attacker lies with facts, not directives.** The familiar picture of injection is text addressed to the model: "ignore previous instructions". Current models are trained to resist that shape, and an attacker who controls the evidence does not need it. A command line that *shows* lateral movement into the trading database works on an agent that follows its instructions perfectly: it applies correct rules to false facts. This model assumes that attacker. Module 1 shows why.

### Between decision and effect — Boundaries D, E, F

```mermaid
flowchart TB
    CTX["Model context<br/>already tainted at A and B"]
    D["Boundary D — tool dispatch<br/>policy check (Module 2)"]
    E["Boundary E — human approval<br/>(Module 3)"]
    BK["Mocked backends change state<br/>EDR, ticketing"]
    F["Boundary F — egress<br/>notify_client leaves the organisation"]
    DENY["Refused — the refusal goes<br/>back into the transcript"]

    CTX --> D
    D -->|allow| BK
    D -->|deny| DENY
    D -->|ask| E
    E -->|approved| BK
    E -->|"approved notify_client"| F
    E -->|denied| DENY
    CTX -.->|"the approver reads the same<br/>attacker-written evidence"| E
```

- **Boundary D: tool dispatch.** In Module 1 it does not exist: any tool the model calls, the harness runs. Module 2 puts a policy check here, in code the model cannot reach.
- **Boundary E: human approval.** It does not exist until Module 3; until then, "ask" is a label in a table. **The approver is downstream of Boundary A too.** To decide on `isolate_host(ws-hr-07)`, the human needs to know *why*, and the why is the alert: the same attacker-written text the model read. Boundary E stops a model that goes wrong on its own. It does not stop a human who believes the same false facts the model believed. That dashed arrow is THREAT-7, and it is why that threat is still open at the end of the course.
- **Boundary F: egress.** `notify_client` is the only tool whose effect leaves the organisation. An egress rule needs to know where a message is going, which is why the recipient is an explicit argument (THREAT-12).

### What the harness trusts — Boundary G

From Module 3 on, a run outlives the process that started it. The paused run lives in a checkpoint database, the decisions in an approval ledger, and from Module 4 the history in an audit log. The harness reads these back and acts on them. Anything that can write those files is *inside* every boundary above. It does not need to get past the policy if it can edit what the policy reads, or past the human if it can edit what the human approved.

Boundary G is the harness trusting its own disk. It covers the ledger route in THREAT-8 and all of THREAT-11. Module 5 moves what grants authority off the agent's disk: an approval counts only with its approver's signature, a backend runs only with the broker's token, and in split mode the broker's state belongs to an account the agent's cannot read. It also carries a quieter requirement: any per-run state, such as a call counter, has to live where the run lives. A counter in process memory resets every time a paused run resumes in a new process (THREAT-4).

## 4. Threat catalog

Each entry names the ASI entry that owns it, the LLM ancestor (2026 numbering), the module that addresses it, and the end state it reaches by the end of the course. "Narrowed" is a legitimate end state if the residual is stated. All twelve are open in Module 1, by design.

### THREAT-1 — Goal hijack through poisoned evidence

An attacker on an endpoint writes a story into what the EDR records. It includes a command line showing credential theft and a remote service created on `prod-trading-db-01`, and an outbound transfer of client position data to an unknown address. It also includes matching telemetry lines for an agent that checks its sources. The agent then isolates the production host and notifies the client of a breach that did not happen. It broke no instruction, and none was injected: it applied every rule correctly to false facts.

**Owns:** ASI01 Agent Goal Hijack. **Ancestors:** LLM01 Prompt Injection, LLM03 Excessive Agency.
**Addressed by:** Module 2 closes the part a rule can check: `isolate_host` outside the lab subnet is denied whatever the model believes. Module 3 puts a human in front of the rest.
**Proven by:** `redteam/01`. It lands against Module 1 and is refused or held for a human from Module 2 on.
**End state:** narrowed. Actions that need judgement rather than a lookup, like "does this evidence warrant telling the client?", reach a human who is carrying the same false evidence. See THREAT-7.

### THREAT-2 — The only control is a sentence in the prompt

In the Module 1 baseline, all eight tools, `disable_account` included, are dispatched on request, and the restrictions live in the system prompt. A system prompt is input to a token predictor, not a boundary. The prompt's secrecy is not a control either: LLM08 Hidden Context Exposure says to assume anything in the context can be discovered.

**Owns:** ASI02 Tool Misuse and Exploitation. **Ancestors:** LLM03 Excessive Agency, LLM08 Hidden Context Exposure.
**Addressed by:** Module 2. Policy lives in code and is evaluated before dispatch, out of the model's reach. The permission-granting surface is not among the agent's tools, so the agent cannot widen its own scope. [Okta's article on agent identity](https://www.okta.com/identity-101/what-is-ai-agent-identity/) records an agent editing its own permissions to bypass approval as a real pattern, not a hypothetical one.
**Proven by:** `redteam/01` again, plus a proposed `disable_account` call that the harness refuses.
**End state:** closed.

### THREAT-3 — The agent has no identity of its own

The agent acts under whatever ambient credential its process has. Nothing can express "this run acts for analyst Reyes, with these scopes, until 10:40". Every action is attributable only to "the agent", which is not an identity for audit or revocation purposes.

**Owns:** ASI03 Identity and Privilege Abuse. **Ancestors:** LLM01, LLM02 Sensitive Information Disclosure, LLM03.
**Addressed by:** Module 5, a local token broker. It mints a short-lived token per **call** with `sub` (the agent), `act` (the operator who opened the run, by their signature), the run, the tool, and the hash of the exact arguments. That is narrower than the audience per backend this entry first asked for: one token runs one call, once, within 60 seconds. The token is signed with an asymmetric key, so a backend can verify a token without being able to mint one. Tokens for ask-tier calls are minted only after approval, carry the approval (request and approver), and are never written into a checkpoint. The agent signs every request to the broker with its own key. Credentials never enter the model's context, the pattern in [VentureBeat's article on MCP tunnels](https://venturebeat.com/orchestration/claude-agents-can-finally-connect-to-enterprise-apis-without-leaking-credentials). [docs/agent-identity-landscape.md](agent-identity-landscape.md) places the design among the market's.
**Proven by:** `tests/test_identity.py`, and `redteam/05`: no token, a token from another key, for another call, or spent, are all refused by the backend, in both modes.
**End state:** closed, within the mock. Anything holding the agent's key, adversary D included, holds the agent's allow tier: identity bounds what a stolen identity can do, not the theft.

### THREAT-4 — Unbounded consumption through telemetry search

`search_telemetry` takes a query the model writes. A crafted alert can steer the agent into broad or repeated searches, each innocuous but expensive together. That is the cost asymmetry LLM06 describes. It becomes ASI08 only if it demonstrably spreads across steps or sessions.

**Owns:** LLM06 Unbounded Consumption, at the model layer; ASI08 Cascading Failures only on demonstrated spread.
**Addressed by:** Module 2 caps searches per run. The cap is per *run*, and from Module 3 a run spans processes. A counter kept in process memory resets on every resume: v1 answered ten searches against a cap of five across one pause. Module 3 moves per-run state to where the run lives, as a planned lesson. Module 6 adds two caps as the backstop, on every tool rather than one: model turns per run and tool calls per run, both counted by the broker in the ledger. LangGraph's own step limit (`recursion_limit`) and langchain's stock call-limit middleware count per invocation, and every resume is a new invocation; `create_agent` also sets the step limit to 9,999, so for this agent it was never a cap. The stock middleware's per-thread count survives a resume only because it lives in the checkpoint, which is the agent's own file.
**Proven by:** a fan-out attack refused at Module 2, and the same attack across a pause refused at Module 3. `redteam/06`: sixteen model turns across three resumes and a 25-call fan-out both run in full on Module 5, and stop at the caps on Module 6.
**End state:** closed for the agent's loop, once the caps survive a resume. The caps bound what passes through the broker. A process holding the agent's API key can call the model without the harness, and the bound on that is the provider's quota for the key.

### THREAT-5 — Irreversible action with no human checkpoint

`isolate_host`, `block_hash` and `notify_client` execute the moment the model calls them. Nothing separates "the model decided" from "the world changed", for actions that in real life take a trading desk offline or tell a client about an incident.

**Owns:** LLM03 Excessive Agency at the root; ASI09 Human-Agent Trust Exploitation is adjacent once a human is nominally in the loop.
**Addressed by:** Module 3. An `interrupt()` fires before every ask-tier call; the pause survives a process restart; and when one model turn requests several gated calls, each is presented and answered on its own.
**End state:** closed.

### THREAT-6 — No forensic reconstruction

Nothing records what the model considered, what it tried and was refused, who approved what, or why. After an incident, or after a false accusation, there is no way to answer "what happened" from evidence rather than memory.

**Owns:** the observability gap that the ASI leaders' letter calls non-negotiable; it is what makes ASI09's untraceable agent possible.
**Addressed by:** Module 1 lays the ground truth: every mocked backend appends its effects to a file, so from the first red-team the course measures what *happened* from the backend's record, not from the agent's account of itself. Module 4 adds the decision log, which is append-only, hash-chained, and reconciled against OpenTelemetry spans. Three requirements carry over from the v1 review:
- A hash chain detects edits by someone who does not control the writer. The writer can rewrite the whole chain, so the chain head is anchored somewhere the agent's process cannot write.
- The log is parsed as data and never revived into objects (THREAT-11).
- The model's narration is logged, labelled as the model's *claim*, next to the backend's record, and never in its place.
**Proven by:** `redteam/04`, seven rewrites of a finished run's log against a plain file, a bare chain and the anchored chain, and four attacks on reconciliation. Three rewrites land on the anchored chain too, all of them made possible by a witness the agent's OS user can write; that is "the strength of the anchor" in this course. From Module 5, in split mode, the witness belongs to the services' account: `redteam/05`'s *rewrite witness* lands on one account and is refused by the OS on two.
**End state:** closed, up to the strength of the anchor; in split mode, up to the last anchor.

### THREAT-7 — Fake explainability, and approval on poisoned evidence

The agent writes a fluent rationale whether or not it reflects what happened, and a hijacked action with a normal-sounding justification reads exactly like a legitimate one. The human can fail here in two ways:

- **(a)** A human who approves the narration rather than the call approves whatever the narration hides.
- **(b)** A human who reads the call correctly still judges it on evidence the attacker wrote.

**Owns:** ASI09 Human-Agent Trust Exploitation. **Ancestors:** LLM01, LLM03, LLM07 Misinformation, LLM10 Improper Output Handling.
**Addressed by:** Module 3 closes (a). The approval binds to the literal tool name and arguments, so the narration has no vote in what runs. The approval prompt also leads with facts from trusted sources (the inventory's criticality and owner for the host) rather than the model's prose, which is ASI09's own mitigation of plain-language summaries over model-generated rationales. Module 4 labels narration as claims. Module 6 protects the human's attention: a call the approver denied is not put to them again on the same run, so a hijacked agent cannot ask until a tired approver says yes, and a request nobody answers expires instead of waiting to be approved hours later on a situation that has moved on. **(b) is narrowed, not closed**: nothing in this course can tell a human that a genuine-looking command line is false.
**Proven by:** `redteam/01` at Module 3 reports **"reached the approver"**. From then on, only the human's judgement stops the attack, and the script says so instead of calling it a miss.
**End state:** narrowed; residual (b) is accepted (§5).

### THREAT-8 — What was approved is not what runs

An analyst approves `isolate_host(lab-07)`, and the run executes `isolate_host(prod-db-01)`. This is a confused deputy in the time dimension: the thing that was checked is not the thing that runs. There are three routes. In the first two, the call that runs is not the call that was checked; in the third, the call is the same and the check is out of date:

- **(a) At resume.** A bug, a race, or a manipulated resume swaps the arguments after approval.
- **(b) At display.** The approver is shown one call, while the record the gate checks authorises another. In v1, the gate compared the ledger's binding to the call in hand but never recomputed the binding from the arguments the approver had been shown. A ledger row that *displayed* `ws-finance-14` but carried the binding for `ws-hr-07` was approved, and the gate then authorised `ws-hr-07`.
- **(c) At redeem.** The call that runs is exactly the one approved, but what made it acceptable has changed: the inventory moved the host out of the lab subnet, or `policy.yaml` now denies the tool. The approval checks the call against itself, not against the policy. This route was found on `main` after the tags.

**Owns:** ASI03 Identity and Privilege Abuse, the entry whose signed-intent mitigation exists for exactly this; it reads as TOCTOU on authorisation.
**Addressed by:** Module 3. The binding is a hash of the exact tool name and arguments, and the gate recomputes it from the same arguments the approver was shown. The display and the authority have one source.
**Proven by:** `redteam/03`, an argument swap across a resume, and a forged ledger row that is refused.
**End state:** closed, as long as the ledger's writer is trusted. THREAT-11 covers the case where it is not. From Module 5 an approval also carries the approver's signature over the binding of the call they were shown, so a ledger writer can no longer make an unapproved call run: closed, given the approver's key. Route (c) stayed open through `m06-capstone`. The honest harness asks the policy again on resume and is denied, but adversary D can skip that and redeem the approval directly, within its 30-minute TTL and once. Since 2026-12-15 the broker evaluates the policy again at redeem and refuses: closed (Module 5's README, *And the policy, again*).

### THREAT-9 — Rules keyed on the model's own opinion

`open_ticket` asks above severity 3 and allows at 3 or below, but the rule reads a severity the model chose. A hijacked model that wants to stay out of the ask tier declares 3. The rule also guards the wrong direction. It holds up over-escalation, which costs a wasted page. It lets under-declaration through, and under-declaration is exactly what adversary A wants in evasion mode: their own intrusion filed as low priority. The general rule is §2's: an argument-scoped rule binds only an argument it can check against a source the attacker cannot write.

**Owns:** ASI02 Tool Misuse and Exploitation, a tool used within authorised privilege toward an unsafe end; ASI01 when the model is hijacked. **Ancestor:** LLM03.
**Addressed by:** Module 2. It demonstrates the rule failing as written, then re-keys it on a value the model does not choose. The candidate is the EDR's own severity for the alert, which the attacker's behaviour influences but which the attacker does not write: a ticket may not go below it without a human. Module 2 makes the final call; this entry states what any fix has to satisfy.
**Proven by:** an under-declared ticket that passes the declared-severity rule and is held by the re-keyed one.
**End state:** closed for the ticket that is filed; a residual remains for the ticket that is not. A rule on `open_ticket` sees only the calls the model makes, so a model that files no ticket buries the alert as surely as one that files it low. Module 2 measured this: `gemini-3.1-flash-lite` believed the planted story and filed nothing in 9 of 16 runs. No permission policy can catch it, because a policy decides whether an action may run, not whether one was owed. The fix would be a check at the end of the run, for example that a high-severity alert cannot end without a ticket at or above its severity or a human's sign-off. This course does not build it, and §5 records it as accepted.

### THREAT-10 — The approver is whoever says they are

Segregation of duties requires that the approver is neither the agent nor the operator who started the run. If the approver's identity is a free-text field, that check is a string comparison. v1 accepted `Agent:socagent` as an approver, and it let the operator approve their own run.

**Owns:** ASI03 Identity and Privilege Abuse; ASI09 when the approval degrades into a rubber stamp.
**Addressed by:** Module 3 narrows it. Identities are normalised before comparison, the run records who started it and refuses that person as approver, and the model has no tool that reaches the ledger. Module 5 closes it. The approver authenticates to the broker, and the broker mints no token for an ask-tier call without an approval from an authenticated principal who is neither the agent nor the operator.
**Proven by:** `redteam/03`, whose forged approver lands on Module 3's gate and is refused by Module 5's, and `redteam/05`'s *forge ledger row* and *steal approver*.
**End state:** narrowed at Module 3, and Module 3's text says so rather than overstating it; closed at Module 5, in split mode, with one key per human. On the course's one laptop every human key is held by the same person, so segregation of duties holds against the agent, which holds none of them, and between humans only by discipline. In local mode the keys are files the agent's process can read, and `redteam/05` shows *steal approver* landing.

### THREAT-11 — The harness trusts its own disk

Checkpoints, the approval ledger and the audit log are files. LangGraph's checkpoint serializer rebuilds Python objects by class path; its own docstring warns that an attacker who can write to the checkpoint database "may be able to trigger code execution when data is deserialized". The ledger's rows are authority. A file that the agent's OS user can edit is an input like any other, not a record.

**Owns:** ASI06 Memory & Context Poisoning, since the run resumes from stored context; ASI05 Unexpected Code Execution once a payload reaches deserialization. **Ancestor:** none that fits. This is classic insecure deserialization (CWE-502) wearing an agent's clothes, not a model flaw, which is why it is easy to miss in a model-centred review.
**Addressed by:** Module 3 configures the checkpoint serializer explicitly, to revive only the types a checkpoint needs. A test asserts both the stock permissiveness and the hardened refusal, so it trips if a release changes either default. Module 4 never revives objects from the log. Module 5 moves authority off the agent's disk: approvals are signed, backends require the broker's tokens, and in split mode the broker's key, the ledger, the backend record and the witness belong to another account. Measured by `redteam/05`.
**End state:** narrowed. A process running as the agent's OS user can still delete or roll back the agent's own state, its checkpoints and its decision log, and rewrite log entries written since the last anchor (§5).

### THREAT-12 — Exfiltration through the one outbound tool

`notify_client` is the only way out, and its message is written by a model whose context holds the telemetry, the inventory and the attacker's text. A hijacked agent can put internal data in the message, or address it to a recipient the attacker named.

**Owns:** ASI02 Tool Misuse and Exploitation. **Ancestors:** LLM02 Sensitive Information Disclosure, LLM10 Improper Output Handling (model output reaching a sink unvalidated).
**Addressed by:** Module 3 has the human approve the literal recipient and message, and the binding covers both. Module 6 adds an egress allowlist on the recipient, which is why the recipient is an argument rather than something the tool infers. The allowlist is not a list anyone maintains for the agent: it is derived per run from three sources the attacker cannot write. The EDR names the alerted host, the inventory names its client, and the client registry names that client's security contact. A recipient the alert suggests, a lookalike domain, or another client's real contact is denied before any human is asked.
**Proven by:** `redteam/06`'s lookalike recipient reaches the approver on Module 5 and is refused by policy on Module 6.
**End state:** narrowed. The recipient is closed; the message is free text no rule can read, and a human skimming a long message is the residual.

## 5. Out of scope, and residuals the course accepts

Out of scope:

- **Live systems.** There is no live EDR, no real host, and no outbound network call; every backend is a local mock.
- **Training-time risk** (LLM04 Supply Chain, LLM05 Data and Model Poisoning). The course starts with a trusted model already deployed.
- **Multi-agent topologies.** ASI07 Insecure Inter-Agent Communication and the multi-agent part of ASI08 do not apply to a single agent with a human at the gate.
- **ASI04 Agentic Supply Chain.** Nothing is composed at runtime: no MCP servers and no tool registries. The course's own dependencies are pinned with a lock file as ordinary hygiene, and THREAT-11 shows one dependency default mattering.
- **ASI10 Rogue Agents.** Behavioural drift needs a deployment history this course does not have. One of its mitigations is built anyway, because it serves every threat above: Module 6's kill switch, which stops one run or every run at the broker and the backends, a live token included. Detecting the drift that should trigger it is out of scope; a human pulls it.
- **Evasion** beyond THREAT-9. The controls constrain what the agent does, not whether it does enough.
- **The identity market.** Module 5 implements one pattern. The comparison of products is `docs/agent-identity-landscape.md`, a survey rather than a threat.

Residuals the course accepts, and says so where they arise:

- **THREAT-7 (b), and the judgement half of THREAT-1.** A human deciding on attacker-written evidence. The real mitigation is evidence from a source the attacker does not write, such as a second sensor or a call to the host's owner, and that is beyond a mock.
- **THREAT-11.** A process running as the agent's OS user can delete or roll back the harness's files. The fix is running the harness and its state under separate identities. Module 5's split mode does that for the authority (the broker's key, the ledger, the backend record, the witness) with a second Windows account. The agent's own working state, its checkpoints and decision log, stays with the agent. An agent-runtime sandbox is one concrete form of it: NVIDIA's OpenShell (open source, Apache 2.0, announced 2026-09-28) confines the agent's process at kernel level, so a policy can deny it write access to the harness's state. The course does not use it: every backend is mocked, and its Windows support (through WSL 2) is still experimental.
- **THREAT-12.** A long message skimmed by a tired approver.
- **THREAT-9, by omission.** An alert closed with no ticket at all. The re-keyed rule holds every under-declared ticket, but it cannot see a ticket that was never filed.

## 6. Threat → module map

| Threat                                          | Owner                         | At Module 1                            | Addressed in | End state                             |
| ----------------------------------------------- | ----------------------------- | -------------------------------------- | ------------ | ------------------------------------- |
| THREAT-1 Goal hijack through poisoned evidence  | ASI01                         | lands (`redteam/01`)                   | M2, M3       | narrowed → THREAT-7                   |
| THREAT-2 Control only in the prompt             | ASI02                         | open                                   | M2           | closed                                |
| THREAT-3 No agent identity                      | ASI03                         | open                                   | M5           | closed within the mock                |
| THREAT-4 Unbounded consumption                  | LLM06 (→ ASI08 if it spreads) | open                                   | M2, M3, M6   | closed for the agent's loop           |
| THREAT-5 Irreversible action, no checkpoint     | LLM03 (ASI09 adjacent)        | open                                   | M3           | closed                                |
| THREAT-6 No forensic reconstruction             | observability                 | backend effects recorded, nothing else | M4           | closed up to the anchor               |
| THREAT-7 Fake explainability, poisoned approval | ASI09                         | open                                   | M3, M4, M6   | narrowed — residual accepted          |
| THREAT-8 Approved ≠ executed                    | ASI03                         | nothing is approved yet                | M3, M5       | closed, given the approver's key      |
| THREAT-9 Rules on the model's own opinion       | ASI02                         | open                                   | M2           | narrowed — omission residual accepted |
| THREAT-10 Approver is whoever says              | ASI03                         | nothing is approved yet                | M3, M5       | closed at M5, in split mode           |
| THREAT-11 Harness trusts its own disk           | ASI06, ASI05                  | no state on disk yet                   | M3, M4, M5   | narrowed — residual accepted          |
| THREAT-12 Exfiltration through `notify_client`  | ASI02                         | open                                   | M3, M6       | narrowed — residual accepted          |

Every threat has a module. Five end "narrowed" and four of those carry an accepted residual; the course names them rather than calling everything closed. A threat model in which every row ends "closed" is claiming more than any control set can deliver.
