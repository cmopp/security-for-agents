"""Module 4: an audit trail that answers "why".

- log.py: the decision log, append-only and
  hash-chained, read as data.
- anchor.py: the chain's head, published to a witness
  the log's writer does not control.
- events.py: what goes on the log, one function per
  kind of entry.
- spans.py: OpenTelemetry spans, a second witness, and
  the trace context backends record with each effect.
- middleware.py: the span around every tool call, and
  every model turn on the log.
- reconcile.py: the log, the spans and the backend
  record, checked against each other.
- whodunnit.py: who did this, and why, from the
  records alone.
"""
