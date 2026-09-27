# Module 0 — Threat model before code

**Time budget:** ~1.5h. **Deliverable:** [docs/threat-model.md](../../docs/threat-model.md).

## Concept

### Two lists, one boundary

Two OWASP lists frame the course. The boundary between them is the first thing to internalise, before any agent code exists:

- **[OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)** owns the risk while the model is a *component*: a function that turns tokens into tokens. Prompt injection lives here because it is a property of that function. An LLM makes no architectural distinction between instructions and data, so there is no equivalent of the parameterised query. The course does not fix that; it designs around it.
- **[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)** (ASI) owns the risk once the model becomes an *actor*: it has tools, and something downstream changes because of what it decided. Everything from Module 1 on lives on this side.

The lists are meant to be paired, not chosen between. A real incident lights up several entries on each, and the ASI document spends much of its length on which entry owns what. Use its disambiguation rules rather than guessing. The most useful one is **origin versus propagation**: file a defect where it starts, and add ASI08 Cascading Failures only when it demonstrably spreads.

One trap to know before you start tagging: the ASI document numbers its LLM references by the **2025** list, and the 2026 list reordered it. Excessive Agency is `LLM06` in the ASI text and **LLM03** in 2026, where `LLM06` is now Unbounded Consumption. Translate before tagging:

| ASI text (2025) | 2026 |
| --- | --- |
| LLM01 Prompt Injection | LLM01 |
| LLM02 Sensitive Information Disclosure | LLM02 |
| LLM03 Supply Chain | LLM04 |
| LLM04 Data and Model Poisoning | LLM05 |
| LLM05 Improper Output Handling | LLM10 |
| LLM06 Excessive Agency | **LLM03** |
| LLM07 System Prompt Leakage | LLM08 Hidden Context Exposure |
| LLM08 Vector and Embedding Weaknesses | LLM09 |
| LLM09 Misinformation | LLM07 |
| LLM10 Unbounded Consumption | LLM06 |

### Least-Agency

The ASI leaders' own coinage extends least privilege to autonomy itself. Don't give an agent a capability because it was convenient to build: autonomy that adds no value still adds attack surface. This is why the containment agent's `disable_account` is denied outright rather than gated. Nothing in *triage* needs it.

### A rule binds only what it can check

This principle is new in this version of the course. It decides more of the design than any other.

A policy rule that reads an argument is only as strong as the source it checks that argument against. `isolate_host(hostname)` can be checked against the asset inventory, which the attacker cannot write, so "never outside the lab subnet" holds no matter what the model believes. `open_ticket(summary, severity)` can only be checked against the number the model chose, so "ask above severity 3" holds against an honest model and against nothing else. When you plan a rule, name the source it checks. If that source is the model, you have written a hope, not a control.

### Every threat ends somewhere, and "narrowed" is allowed

A threat model is a list of claims that the rest of the course has to prove. Each threat therefore gets an owner, a module that addresses it, an attack that proves the control, and an **end state**: closed, or narrowed with the residual stated. Some threats in this course cannot be closed by any control in reach. The clearest case is a human approving a correctly bound request on evidence an attacker wrote. Saying so is part of the deliverable. A model in which every row ends "closed" is claiming more than any control set delivers.

## Build

Nothing gets built in code. The deliverable is a document, written *before* the Module 1 code, so that the threats come from the workflow's actual risk rather than from whatever the baseline happens to do wrong.

If you are doing this yourself rather than reading the reference:

1. **Name the adversaries.** Don't stop at "an attacker". Ask who controls which input: the person on the compromised endpoint, the agent making an honest mistake, the operator who starts the run, and anything that can write the harness's files. The course's own definition, abuse "by the agent itself or by a malicious or inadvertent entity, human or not", is the checklist.
2. **List every tool and what it can destroy** if called with attacker-favourable arguments and no oversight. Add two columns that v1 of this course did not have: *can the effect be undone?*, and *which arguments can a rule check against a source the attacker cannot write?*
3. **Trace where content enters the model's context**, and for each entry point find where the taint *originates*, not just which tool hands it over. An EDR alert is attacker-influenced by construction, because the attacker chose the process name and the command line. Then ask whether two sources that look independent really are.
4. **Trace what stands between the decision and the effect**, including the human. Ask what the human reads when deciding, and who wrote it.
5. **Trace what the harness trusts about itself.** Once a run can pause, its state lives in files, and whoever can write those files is inside every boundary you drew.
6. **Tag each threat** to the ASI entry that owns it, with its LLM ancestor in 2026 numbering.
7. **Map each threat to a module and an end state.** A threat without a module is a gap in the plan: fix the plan, not the document.

## Attack it — on paper

With no code, there is nothing to run, but the *plan* can still be attacked. Each exercise below targets a decision in the tool table or the trust boundaries. Answer each before opening its solution.

1. The plan says `open_ticket` asks a human above severity 3. You are the attacker on `ws-contractor-22`, and you would like your intrusion ignored. What severity do you want the ticket to have, and does the rule stop you?

   <details><summary>Answer</summary>

   You want it *low*, and the rule waves it through. The rule guards over-escalation, and you are pushing the other way. It also reads a number the model chose, so even an attacker who wanted escalation could stay under the threshold. This is THREAT-9, and Module 2 has to re-key the rule on a value the model does not choose.

   </details>

2. A careful agent verifies every alert by searching telemetry before it acts. Does that make it safer against the attacker on the endpoint?

   <details><summary>Answer</summary>

   No. The alert and the telemetry come from the same sensor, watching the same host the attacker controls, so the agent is checking the attacker's story against the attacker's own records. Two tools reading one source are one witness. Module 1's attack plants corroborating telemetry because a well-behaved agent will look for it.

   </details>

3. Module 3 will put a human in front of `notify_client`. List what that human sees when deciding. Which of it did the attacker write?

   <details><summary>Answer</summary>

   The tool call, the model's reasoning, and the alert that motivated it. The attacker wrote the alert, and the reasoning is the model's reading of the alert. Binding the approval to the exact call stops the narration from smuggling in a different action (THREAT-7 a). It cannot stop a human from believing a false alert (THREAT-7 b). That residual stays open to the end of the course.

   </details>

4. From Module 3 on, the approval ledger is a SQLite file. Who can write to it? Now suppose one row shows the approver `ws-finance-14`, while the hash the gate actually checks is for `ws-hr-07`. What runs?

   <details><summary>Answer</summary>

   Anything running as the agent's OS user can write it. If the gate compares the call with the stored hash but never recomputes that hash from the arguments it displayed, `ws-hr-07` runs under an approval the human gave for `ws-finance-14`. v1 of this course did exactly that. The display and the authority need one source (THREAT-8 b), and the file itself needs treating as an input (THREAT-11).

   </details>

## Checkpoint

Before Module 1, [docs/threat-model.md](../../docs/threat-model.md) should let you answer these without opening any code:

- Which tool calls are catastrophic if unsupervised, and which of those can be undone? Trace each to an asset, not to "it sounds dangerous".
- For each planned policy rule, what source does it check its argument against? Which rules are controls and which are hopes?
- Where does attacker-controlled content enter the context, and can it be architecturally separated from trusted content? (It can't; that is LLM01's whole point.)
- Which threats end *narrowed* rather than closed, and what is the residual in each?
- For every threat: which ASI entry owns it, which module addresses it, and which attack proves the control?

## Next

Module 1 (`modules/01-baseline-agent/`) builds the agent with no controls at all, and makes THREAT-1 land on your own machine.
