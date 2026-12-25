"""W3C propagation with optional, bounded OTLP export. Never record request data."""
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from os import getenv

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ALWAYS_ON, ParentBased
from opentelemetry.trace import Span, SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

_propagate = TraceContextTextMapPropagator()


@lru_cache(maxsize=1)
def tracer() -> trace.Tracer:
    endpoint = getenv("MPVM_OTLP_ENDPOINT", "").strip()
    role = getenv("MPVM_TRACE_SERVICE", "mpvm")
    provider = TracerProvider(
        resource=Resource({"service.name": role}),
        sampler=ParentBased(ALWAYS_ON) if endpoint else ALWAYS_OFF,
    )
    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(
            OTLPSpanExporter(endpoint=endpoint, timeout=3), max_queue_size=2048,
            max_export_batch_size=128, schedule_delay_millis=1000,
        ))
    return provider.get_tracer("mpvm")


def header() -> str | None:
    carrier: dict[str, str] = {}
    _propagate.inject(carrier)
    return carrier.get("traceparent")


def identifier() -> str | None:
    state = trace.get_current_span().get_span_context()
    return trace.format_trace_id(state.trace_id) if state.is_valid else None


@contextmanager
def span(name: str, *, parent: str | None = None, kind: SpanKind = SpanKind.INTERNAL) -> Iterator[Span]:
    context = _propagate.extract({"traceparent": parent}) if parent else None
    with tracer().start_as_current_span(
        name, context=context, kind=kind, record_exception=False, set_status_on_exception=False,
    ) as current:
        try:
            yield current
        except BaseException:
            # Driver messages and arguments can include assets or credentials.
            current.set_status(Status(StatusCode.ERROR))
            raise


def failed() -> None:
    trace.get_current_span().set_status(Status(StatusCode.ERROR))
