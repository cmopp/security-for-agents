"""Module 5: agent identity, and a broker that holds
the authority the agent's process used to hold.

- keys.py: Ed25519 key pairs, and the registry of
  principals (humans and the agent) and their public
  keys.
- tokens.py: the three signed things: access tokens,
  request assertions, approval decisions.
- broker.py: the policy decision point. Decides every
  call, keeps the ledger, runs the gate's checks, and
  mints the tokens.
- services.py: the front door to the broker and the
  backends; checks every signature before anything
  runs.
- client.py: how a process talks to the services, as
  one principal, in local or split mode.
- server.py: the services over HTTP, for split mode.
- cli.py: setting up keys and principals, opening a
  run as its operator, and checking what this account
  can reach.

The backends' side is socagent/backends/gateway.py,
which holds only the broker's public key.

Nothing is imported here, so that importing one part
does not pull in the rest.
"""
