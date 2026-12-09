"""Structured logs: one JSON object per line, with secrets removed."""

from __future__ import annotations

import json
import logging

import pytest

from gateway.logging import configure_logging, get_logger


def test_json_lines_without_secrets(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO", "json")
    get_logger("t").info(
        "call", agent="alder-support", access_token="eyJ.secret", client_secret="s3cret",
        db="postgresql://gateway_app:hunter2@db:5432/platform",
    )  # fmt: skip
    logging.getLogger("uvicorn.error").warning("started")
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    first = lines[0]
    assert first["event"] == "call"
    assert first["agent"] == "alder-support"
    assert first["access_token"] == "***"
    assert first["client_secret"] == "***"
    assert first["db"] == "postgresql://***:***@db:5432/platform"
    assert lines[1]["level"] == "warning"
    assert lines[1]["logger"] == "uvicorn.error"


def test_console_format_and_level_filter(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("WARNING", "console")
    log = get_logger("t")
    log.info("hidden")
    log.warning("shown", token="abc")
    err = capsys.readouterr().err
    assert "hidden" not in err
    assert "shown" in err
    assert "abc" not in err
