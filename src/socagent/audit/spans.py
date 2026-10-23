"""OpenTelemetry spans: a second witness to the same
run, written by a different pipeline.

The harness opens a span for each process of a run (a
"run segment") and, inside it, one span per tool call,
with the run's thread id and the call's id as
attributes. A backend called inside a tool span
records that span's trace context next to its effect
(backends/record.py), the way a real backend logs the
W3C `traceparent` header of the request it served. The
backend knows nothing about runs. The span is what
ties its effect to a run and a call, across the
processes a run spans, which Module 3 could not do.

In a deployment these spans leave the host as they
end, through an exporter to a collector the agent does
not run (OTLP to Jaeger, Tempo, a vendor). That makes
them an independent record: the decision log says what
the harness decided, the spans say what the runtime
saw, and the backends say what happened, and
socagent/audit/reconcile.py checks the three against
each other. Here the exporter writes
`<state dir>/spans.jsonl`, under the same OS user as
everything else, which is the same limit anchor.py
states.

The provider is this module's own, not the global one,
so importing socagent never changes the tracing of a
program that embeds it.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)

from socagent.audit import log
from socagent.backends import record

FILE_NAME = "spans.jsonl"

_provider: TracerProvider | None = None
_write = threading.Lock()


def path() -> Path:
    return record.state_dir() / FILE_NAME


def stamp(nanoseconds: int | None) -> str:
    if nanoseconds is None:
        return ""
    moment = datetime.fromtimestamp(
        nanoseconds / 1e9, timezone.utc
    )
    return moment.isoformat(timespec="milliseconds")


def as_dict(span) -> dict:
    context = span.get_span_context()
    parent = span.parent
    return {
        "name": span.name,
        "trace_id": f"{context.trace_id:032x}",
        "span_id": f"{context.span_id:016x}",
        "parent_id": (
            f"{parent.span_id:016x}" if parent else None
        ),
        "start": stamp(span.start_time),
        "end": stamp(span.end_time),
        "status": span.status.status_code.name,
        "attributes": dict(span.attributes or {}),
    }


class JsonlExporter(SpanExporter):
    """Writes each finished span as one JSON line. The
    path is resolved on every export, so a test or a
    red-team run that points SOCAGENT_STATE_DIR
    elsewhere gets its own file."""

    def export(self, spans) -> SpanExportResult:
        text = "".join(
            json.dumps(as_dict(s)) + "\n" for s in spans
        )
        target = path()
        target.parent.mkdir(parents=True, exist_ok=True)
        with _write, target.open(
            "a", encoding="utf-8"
        ) as f:
            f.write(text)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        pass


def tracer():
    global _provider
    if _provider is None:
        _provider = TracerProvider(
            resource=Resource.create(
                {"service.name": "socagent"}
            )
        )
        # Simple, not batched: each span is written as
        # it ends, so a process that exits right after
        # a pause loses none.
        _provider.add_span_processor(
            SimpleSpanProcessor(JsonlExporter())
        )
    return _provider.get_tracer("socagent")


def read(target: Path | None = None) -> list[dict]:
    """Every span, as data."""
    result = []
    for line in log.lines(target or path()):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            result.append(item)
    return result
