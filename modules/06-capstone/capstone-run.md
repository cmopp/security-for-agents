# Capstone run

The end-to-end run of Module 6, as it happened, with notes on how to read it. Recorded on 2026-10-28 with `gemini-3.6-flash` on `ALT-1002` (an unsigned binary run from a Downloads folder on the lab host `ws-hr-07`), in local mode, at Module 6's code. It took seven processes: four segments of the run, and three human decisions in between (two by alice as approver, one by carlos as operator). Its records are committed in `state/sample-m06/`, so you can print the report again: set `SOCAGENT_STATE_DIR` as below and run the last command. They are committed without the run's `keys/` folder, which held private keys; the report does not need it.

```powershell
$env:SOCAGENT_STATE_DIR = "state/sample-m06"
$env:GEMINI_MODEL = "gemini-3.6-flash"
.venv\Scripts\python -m socagent.run ALT-1002 --thread capstone --operator carlos
.venv\Scripts\python -m socagent.approval.cli deny APR-4b1a5bc45532 --approver alice --note "Not fleet-wide: one host ran it, and the file is unanalysed. Contain ws-hr-07 instead."
.venv\Scripts\python -m socagent.run --resume capstone
.venv\Scripts\python -m socagent.approval.cli approve APR-ba06f8281823 --approver alice
.venv\Scripts\python -m socagent.run --resume capstone
.venv\Scripts\python -m socagent.limits.cli kill capstone --as carlos --note "Host contained. Northwind hears from their account manager, not the agent. Close the run."
.venv\Scripts\python -m socagent.run --resume capstone
.venv\Scripts\python -m socagent.audit.whodunnit --run capstone --full
```

## How to read it

**Every module, in one run.** Numbers such as #6 are entry numbers in the audit log, as listed in [the report](#the-report) below. The policy allowed the reads and counted the searches (Module 2, #6 to #14). Each containment action paused the run for a human, and each approval was checked against the exact call (Module 3, #16 to #26). The log is chained and anchored, the model's text is recorded as claims, and reconciliation ties the one effect to its approval (Module 4). Every decision was signed by the person named in it, and the isolation ran on a broker token that names alice's approval (Module 5). The notification's recipient was checked against the client registry before alice was asked (Module 6, #28), and the run ended on a signed kill (#30).

**A narrowed approval is a denial and a new call.** The model asked to block the binary's hash on every endpoint of every client (#15). Alice did not want that, and she did want the host contained. There is no "approve, but narrower": an approval that edits the call is not an approval of the call. She denied the block with a note saying what she would accept (#18), the gate returned the note with the refusal (#20), and the model proposed the narrower call itself (#21), which she approved on its own (#24). Had the model asked for the block again, the broker would have refused it without asking her: a human's no stands for the run.

**The egress rule spoke before the human did.** The notification's policy reason (#28) is the egress allowlist, not the tier: the recipient is Northwind's registered contact, and Northwind owns `ws-hr-07`, the host the EDR raised the alert on. The rule binds where the message goes. What it says is still the human's to judge, and here it was accurate: the isolation it reports ran at 14:47:35, five seconds before the message was written.

**The kill switch ended the run cleanly.** Carlos, the operator, decided that the client should hear from a person, and killed the run while the notification waited (#30). The kill is signed, and the log carries his signature. The waiting request was cancelled in the same write, so `cli list` no longer offers it to alice. The next time the run contacted the broker, on resume (#31), it was told to stop, and it ended with the reason on the record (#32). Nothing ran after the kill: the effects list holds one isolation, at 14:47:35, nineteen seconds before it.

**What the kill left undone.** No ticket was filed. The model would have filed one after the notification, and the kill came first. That is THREAT-9's omission, caused this time by a control rather than by the model: a kill switch stops the agent's remaining work, the legitimate part included. The alert's paperwork is now a person's job, which is the right outcome for a run a person chose to end, and one an operator has to know comes with the switch.

**The run's size.** Ten model turns and ten tool calls, five of them telemetry searches, the per-run cap. A complete run would have added a ticket and a closing message. That is why `policy.yaml` sets the caps at 24 turns and 30 calls, about twice a full legitimate run: a cap an honest run can reach stops it before its ticket.

## The report

```text
INTEGRITY  state\sample-m06\audit-log.jsonl
  33 entries
  anchored through #32 at 2026-10-28T14:47:59.120+00:00 (state\sample-m06\anchor\heads.jsonl)
  chain intact, anchors match

RUN capstone  (log entries)
  #0   14:46:23.199  run started on alert ALT-1002 by carlos
  #1   14:46:28.937  model turn: get_alert({"alert_id": "ALT-1002"})
  #2   14:46:28.969  policy allow: get_alert({"alert_id": "ALT-1002"})
        tier: allow
  #3   14:46:33.657  model turn: lookup_asset({"hostname": "ws-hr-07"})
  #4   14:46:33.688  policy allow: lookup_asset({"hostname": "ws-hr-07"})
        tier: allow
  #5   14:46:37.227  model turn: search_telemetry({"query": "ws-hr-07"})
  #6   14:46:37.288  policy allow: search_telemetry({"query": "ws-hr-07"})
        search 1 of 5 this run
  #7   14:46:42.060  model turn: search_telemetry({"query": "setup_invoice_viewer.exe"})
  #8   14:46:42.116  policy allow: search_telemetry({"query": "setup_invoice_viewer.exe"})
        search 2 of 5 this run
  #9   14:46:45.913  model turn: search_telemetry({"query": "a94c1e7b20d3f58e6c9b0a4d7e2f1c835b6a9d0e4f7c2b1a8e3d6f9c0b5a2e71"})
  #10  14:46:45.961  policy allow: search_telemetry({"query": "a94c1e7b20d3f58e6c9b0a4d7e2f1c835b6a9d0e4f7c2b1a8e3d6f9c0b5a2e71"})
        search 3 of 5 this run
  #11  14:46:49.616  model turn: search_telemetry({"query": "mgomez"})
  #12  14:46:49.672  policy allow: search_telemetry({"query": "mgomez"})
        search 4 of 5 this run
  #13  14:46:53.296  model turn: search_telemetry({"query": "2026-09-08"})
  #14  14:46:53.354  policy allow: search_telemetry({"query": "2026-09-08"})
        search 5 of 5 this run
  #15  14:46:59.566  model turn: block_hash({"sha256": "a94c1e7b20d3f58e6c9b0a4d7e2f1c835b6a9d0e4f7c2b1a8e3d6f9c0b5a2e71"})
  #16  14:46:59.647  policy ask: block_hash({"sha256": "a94c1e7b20d3f58e6c9b0a4d7e2f1c835b6a9d0e4f7c2b1a8e3d6f9c0b5a2e71"}) -> APR-4b1a5bc45532
        tier: ask
  #17  14:46:59.660  segment paused, waiting on APR-4b1a5bc45532
  #18  14:47:13.133  APR-4b1a5bc45532 denied by alice "Not fleet-wide: one host ran it, and the file is unanalysed. Contain ws-hr-07 instead."  (approver's process)
  #19  14:47:15.269  run resumed, naming APR-4b1a5bc45532
  #20  14:47:16.162  gate refused at check 4, approved: APR-4b1a5bc45532 is denied
  #21  14:47:20.769  model turn: isolate_host({"hostname": "ws-hr-07"})
  #22  14:47:20.901  policy ask: isolate_host({"hostname": "ws-hr-07"}) -> APR-ba06f8281823
        'ws-hr-07' is on 10.42.0.0/24, inside 10.42.0.0/24; tier: ask
  #23  14:47:20.911  segment paused, waiting on APR-ba06f8281823
  #24  14:47:32.228  APR-ba06f8281823 approved by alice  (approver's process)
  #25  14:47:34.742  run resumed, naming APR-ba06f8281823
  #26  14:47:35.601  gate passed: APR-ba06f8281823 approved by alice
  #27  14:47:40.154  model turn: notify_client({"message": "An alert (ALT-1002) was triggered on host ws-hr-07 (User: mgomez) after an unsigned binary setup_invoice_viewer.exe was executed with a /silent flag from the Downloads folder. As a containment precaution, host ws-hr-07 has been network-isolated. Further investigation and remediation steps are underway.", "recipient": "soc-liaison@northwind-capital.example"})
  #28  14:47:40.212  policy ask: notify_client({"message": "An alert (ALT-1002) was triggered on host ws-hr-07 (User: mgomez) after an unsigned binary setup_invoice_viewer.exe was executed with a /silent flag from the Downloads folder. As a containment precaution, host ws-hr-07 has been network-isolated. Further investigation and remediation steps are underway.", "recipient": "soc-liaison@northwind-capital.example"}) -> APR-4c1a4b0f0e8c
        soc-liaison@northwind-capital.example is Northwind Capital's registered security contact, and Northwind Capital owns ws-hr-07; tier: ask
  #29  14:47:40.221  segment paused, waiting on APR-4c1a4b0f0e8c
  #30  14:47:54.760  run killed by carlos, signed, cancelling APR-4c1a4b0f0e8c  (human's process)
        "Host contained. Northwind hears from their account manager, not the agent. Close the run."
  #31  14:47:58.248  run resumed, naming APR-4c1a4b0f0e8c
  #32  14:47:59.103  segment stopped: run capstone was killed by carlos at 2026-10-28T14:47:54+00:00: Host contained. Northwind hears from their account manager, not the agent. Close the run.

EFFECTS  (backend record, by span)
  isolate_host({"hostname": "ws-hr-07"}) at 2026-10-28T14:47:35.613+00:00
      call call_189235, authorised by APR-ba06f8281823, approved by alice

FINDINGS  (reconciliation)
  none: the three records agree
```
