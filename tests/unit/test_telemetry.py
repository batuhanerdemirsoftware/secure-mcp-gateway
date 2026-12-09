"""Tracing setup: one provider per process, exported only when an endpoint is configured."""

from __future__ import annotations

import pytest
from opentelemetry.sdk.trace import TracerProvider

from gateway import telemetry


def test_init_tracing_is_idempotent_and_exports_only_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    installed: list[TracerProvider] = []
    monkeypatch.setattr("gateway.telemetry.trace.set_tracer_provider", installed.append)
    monkeypatch.setattr(telemetry, "_configured", False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    offline = telemetry.init_tracing("gateway-test")
    assert offline is not None
    assert offline.resource.attributes["service.name"] == "gateway-test"
    assert offline._active_span_processor._span_processors == ()
    assert telemetry.init_tracing("again") is None, "a second call changes nothing"

    monkeypatch.setattr(telemetry, "_configured", False)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector.invalid:4318")
    exporting = telemetry.init_tracing("gateway-test")
    assert exporting is not None
    assert len(exporting._active_span_processor._span_processors) == 1
    exporting.shutdown()
    assert installed == [offline, exporting]


def test_current_trace_id_inside_and_outside_a_span() -> None:
    provider = TracerProvider()
    assert telemetry.current_trace_id() is None
    with provider.get_tracer("t").start_as_current_span("s") as span:
        assert telemetry.current_trace_id() == format(span.get_span_context().trace_id, "032x")
