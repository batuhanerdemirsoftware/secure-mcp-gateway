"""OpenTelemetry setup: one tracer provider per process, exporting OTLP/HTTP when configured.

The MCP SDK already wraps every MCP message in a span and carries W3C trace context in the
request's `_meta`, so agent -> gateway -> MCP server calls join one trace once each process has
a provider. Without `OTEL_EXPORTER_OTLP_ENDPOINT` nothing is exported (tests, offline use).
"""

from __future__ import annotations

import os

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

_configured = False


def init_tracing(service: str) -> TracerProvider | None:
    """Install a tracer provider named `service`; idempotent (None when already installed)."""
    global _configured
    if _configured:
        return None
    provider = TracerProvider(resource=Resource.create({"service.name": service}))
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    _configured = True
    return provider


def tracer(name: str) -> trace.Tracer:
    """A tracer for our own spans (policy decisions, approvals)."""
    return trace.get_tracer(name)


def current_trace_id() -> str | None:
    """Hex trace id of the active span, for audit records and the dashboard's trace links."""
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None
