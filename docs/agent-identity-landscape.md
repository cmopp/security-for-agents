# Agent identity: the landscape, and where this course's broker sits

Written for [Module 5](../modules/05-agent-identity/README.md). The module builds one pattern, a local token broker; this document places it among the others. Vendor material is cited from the vendors' own articles and the press, and standards by RFC number. It is a survey of approaches, not a product recommendation.

## The question

[THREAT-3](threat-model.md) states the gap: until Module 5 the agent acts under whatever ambient credential its process has, and nothing can express "this run acts for analyst Reyes, with these scopes, until 10:40". OWASP's ASI03 names the root cause as architectural: user-centric IAM has no principal for an agent, so the agent operates in an attribution gap where least privilege cannot be enforced ([OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)).

Every approach in the market answers three questions, and they are worth keeping apart:

1. **Who is the agent?** Whose identity does it act under: the user's, its own, or its own on the user's behalf?
2. **What does it hold?** A standing secret, a short-lived grant, or nothing at all, with credentials injected outside its reach?
3. **Who decides each action, and where?** At login, per session, or per call, and in which process?

## 1. Who the agent is

**Act as the user.** The agent inherits the permissions of whoever invoked it. It is the default of most early integrations, and it breaks in two ways that Anthropic describes for Claude Tag ([*Agent identity*](https://claude.com/blog/agent-identity-access-model)). Agents now run long after the requesting user has left, and in a shared channel there is no single user whose permissions are obviously right. It also defeats audit: every action looks like the user's.

**An identity of its own.** The agent gets its own accounts in each connected system, provisioned and scoped by an administrator. Claude Tag does this per workspace and per private channel, so that what the agent can reach in a legal channel stays walled off from engineering. Its actions appear in each system's own logs under its own service account. Okta's framing is the same from the identity-vendor side: a unique, cryptographically verifiable identity per agent, separate from both human accounts and traditional service accounts, scoped and time-bound rather than shared and persistent ([Okta, *What is AI agent identity?*](https://www.okta.com/identity-101/what-is-ai-agent-identity/)). Ping Identity adds lifecycle governance, so that every agent is a first-class identity with a human owner, access reviews and decommissioning ([VentureBeat on Ping Identity](https://venturebeat.com/security/ping-identity-redefines-the-identity-control-plane-for-the-agentic-enterprise)). The ASI03 mitigations point at agentic identity platforms such as Microsoft Entra, AWS Bedrock Agents, Salesforce Agentforce and Workday's ASOR model.

**Its own identity, acting on someone's behalf.** Delegation keeps both facts: the agent did it, for this person. OAuth 2.0 Token Exchange (RFC 8693) carries it in the `act` (actor) claim, and chains of `act` claims preserve the authority path across agent-to-agent handoffs. Okta lists that path, "verifiable authority paths that preserve accountability", as one of its five control layers.

**This course:** the third. The agent is the principal `agent:socagent`, with its own key pair and, in split mode, its own Windows account. Each token names it as `sub` and names the operator who opened the run as `act.sub`. The operator is whoever signed the opening of the run, not a name the agent was given.

## 2. What the agent holds

The failure every source names is the long-lived secret in the agent's hands. In OWASP's words, a compromised or misdirected agent carries every permission its credentials grant. Three patterns move the secret away:

- **Brokered, short-lived grants.** A broker holds the authority and issues narrow credentials per task or per action. Ping's privileged access for desktop agents is just-in-time and brokered, and avoids exposing standing secrets to the agent. Okta recommends managed identity services in place of hard-coded credentials, with automatic expiry and rotation.
- **Credentials injected outside the agent.** Claude Tag stores credentials per identity and injects them at the network boundary at request time, with outbound traffic to non-allowlisted hosts blocked. Anthropic's self-hosted sandboxes and MCP tunnels go further and split the agent loop from tool execution, so that credentials never appear in the agent's context at all ([VentureBeat's article on MCP tunnels](https://venturebeat.com/orchestration/claude-agents-can-finally-connect-to-enterprise-apis-without-leaking-credentials)).
- **Workload identity.** The process proves what it is from where it runs, with no secret to provision: cloud managed identities, Kubernetes service account tokens, SPIFFE/SPIRE. None of the cited notes covers these; they are the infrastructure layer the agent-identity products sit on.

**This course:** brokered and per call. The agent holds one secret: its own signing key, which proves it is the agent and grants nothing by itself. It also holds the model's API key, which reaches only the model. Every backend call needs an access token minted by the broker for that call, valid for 60 seconds and spendable once. The model never sees a token. The token travels in a context variable for the length of one tool call, never in a tool's arguments or result, and so never in the conversation or the checkpoint.

## 3. Who decides, and where

Okta calls the shift *dynamic authorization*: policy evaluated per action, against context and risk, rather than once at login. ASI03 is more specific. Its mitigation is task-scoped, time-bound tokens **bound to a signed intent**: subject, audience, purpose, session. It also names the failure such tokens prevent, a confused deputy in the time dimension: TOCTOU on authorisation, where the thing checked is not the thing that runs ([THREAT-8](threat-model.md)).

The standard vocabulary separates a **policy decision point** (PDP), which decides, from a **policy enforcement point** (PEP), which refuses what was not decided. The standards that carry a fine-grained decision to the enforcer are OAuth's Rich Authorization Requests (RFC 9396), which describe *what* is authorised in structured detail, and JWT claims in general (RFC 7519).

**This course:** the broker is the PDP. It evaluates `policy.yaml` itself and, for an ask-tier call, runs the gate's eight checks against a decision the approver signed. The backends are the PEPs. Each holds only the broker's public key and runs nothing without a token for exactly that call. The token's claims are the signed intent ASI03 asks for:

| ASI03 asks for | The token carries |
| --- | --- |
| subject | `sub`: `agent:socagent`; `act.sub`: the operator |
| audience | `aud`: the backends, and `tool`: the one tool it runs |
| purpose | `bnd`: the hash of the exact arguments; for an ask, `approval`: the request and its approver |
| session | `thread`: the run; `exp`: 60 seconds; `jti`: spent once |

The agent's harness still runs the policy middleware, but from Module 5 it asks rather than decides. It is the one place that can pause the run and show the model a refusal. Skipping it gains nothing, because without a token no backend runs the call.

## 4. The human in the loop, as an identity

Most products treat the human approver as a UI concern. The course treats the approval itself as a credential. An approval in Module 3 was a row in a SQLite file, and anything that could open the file could write "approved by alice" ([THREAT-10](threat-model.md)). From Module 5 the approver signs a decision with their own key, over the request id and the hash of the call they were shown. The broker records it only if the signature is theirs, and the gate re-verifies it every time the call is redeemed. EU AI Act Article 14 requires effective human oversight of high-risk systems, and the Okta note records the tension with autonomous operation. A signed decision is how oversight becomes evidence rather than a log line.

In a deployment the approver's key is not a file. It is an identity-provider session (OIDC), a hardware key (WebAuthn), or a signing service that requires one of those. The course uses a key file per human because there is one laptop and one person, and says so.

## 5. Sender constraint: the bearer-token limit

A bearer token is spent by whoever holds it. The standards that bind a token to its rightful holder are DPoP (RFC 9449), where the client proves possession of a key on each request, and mutual-TLS-bound tokens (RFC 8705). The course does not use either, and the reason is instructive. Both bind the token to a key *the agent holds*. Adversary D, a process running as the agent's OS user, holds the agent's key too, so sender constraint would not stop it from racing the agent for a live token. What sender constraint does stop is a token used *from somewhere else*: copied off the machine, or leaked through a log. The course's tokens live 60 seconds, are spent once and are never written down, which narrows the same window from the other side.

## 6. What the course's broker is not

- **Not an identity provider.** Principals are registered by hand (`socagent.identity.cli register`). There is no enrolment, rotation or revocation. Revoking a principal means removing it from `principals.json`, and nothing pushes that to anyone.
- **Not networked.** Plain HTTP on 127.0.0.1. A deployment puts TLS in front and usually mTLS between agent and broker.
- **One laptop, one human.** Every human key is held by the same person, so segregation of duties *between humans* rests on discipline in this course. It is enforced against the agent, which in split mode holds no human key.
- **Not a sandbox.** The agent's account can still read and write its own checkpoints and audit log. Split mode protects the *authority* (keys, ledger, witness, backends), not the agent's own working state. A runtime sandbox such as OpenShell, or an out-of-band kill switch, is the layer that confines the process itself (Module 6's controls document).

## 7. Mapping

| Requirement (source) | Market pattern | This course | In a deployment |
| --- | --- | --- | --- |
| Agent has its own identity (ASI03, Okta, Anthropic) | per-agent accounts, agent identity platforms | `agent:socagent`: a key pair and, in split mode, a Windows account | an IdP-issued workload identity |
| Delegation is visible (Okta, RFC 8693) | token exchange, `act` claim | `act.sub` = the operator, who signed the run's opening | token exchange at the IdP |
| No standing secret in the agent (Ping, Anthropic, Okta) | JIT brokered grants, injected credentials | per-call tokens, 60 s, single use, never in a checkpoint | the same, from a real broker or gateway |
| Per-action authorization (Okta, ASI03) | PDP/PEP, signed intent | broker decides every call; backends verify `tool` + `bnd` | a policy engine (OPA, Cedar) behind the broker; RFC 9396 |
| Verify without being able to mint | asymmetric signatures | Ed25519; backends hold the public key only | KMS/HSM-held signing key, JWKS endpoint |
| Human approval is attributable (ASI09, EU AI Act Art. 14) | approval workflows in the IdP or ITSM | approver signs the decision over the call's binding | OIDC / WebAuthn-backed signing |
| Authority out of the agent's reach (THREAT-11) | sandboxes, split loop/execution | split mode: authority under another OS account | separate hosts or services, separate cloud identities |
