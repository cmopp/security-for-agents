"""Mocked backends: an alert store, an asset inventory
with its client-contact registry, telemetry, ticketing,
an EDR, a notification channel and an account
directory. Nothing in this package calls a real
system.

Every call a backend serves is appended to its record
(`record.py`), a file on disk rather than a list in
memory. That record is the course's ground truth: a
red-team decides whether it landed by reading it, never
by reading what the model says it did.
"""
