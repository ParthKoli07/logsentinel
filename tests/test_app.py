from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from logsentinel.rule_config import RuleConfig

APP = Path(__file__).resolve().parents[1] / "app" / "streamlit_app.py"


def test_app_starts_without_errors():
    at = AppTest.from_file(str(APP), default_timeout=15).run()
    assert not at.exception
    assert "LogSentinel" in at.title[0].value

@pytest.mark.parametrize(
    ("service_unavailable", "write_fails", "expected_error"),
    [
        (False, False, None),
        (False, True, "Could not save this batch. Please try again shortly."),
        (True, False, "Database write access unavailable right now. Please try again shortly."),
    ],
    ids=["successful-save", "failed-write", "missing-service-client"],
)
def test_save_batch_from_upload_page(service_unavailable, write_fails, expected_error):
    actor = "analyst@example.test"
    service_client = object()
    sample = APP.parents[1] / "sample_data" / "sample_access.txt"
    upload = SimpleNamespace(name="sample.txt", getvalue=sample.read_bytes)

    at = AppTest.from_file(str(APP), default_timeout=15)
    at.secrets["roles"] = {"admins": [], "analysts": []}
    at.secrets["supabase"] = {"url": "mock", "anon_key": "mock", "service_key": "mock"}
    at.session_state["auth_email"] = actor
    at.session_state["auth_role"] = "analyst"

    service_error = RuntimeError("service client unavailable") if service_unavailable else None
    write_error = RuntimeError("batch write failed") if write_fails else None

    with (
        patch.object(st, "user", SimpleNamespace(is_logged_in=False)),
        patch.object(st, "file_uploader", return_value=upload),
        patch("logsentinel.db.get_client", return_value=object()),
        patch("logsentinel.db.check_connection", return_value=(True, "Mock connection")),
        patch(
            "logsentinel.db.get_service_client",
            return_value=service_client,
            side_effect=service_error,
        ),
        patch("logsentinel.rule_config.get_rule_config", return_value=RuleConfig(5, 3, 600)),
        patch(
            "logsentinel.storage.save_batch",
            return_value="fixture-batch",
            side_effect=write_error,
        ) as save_batch,
        patch("logsentinel.audit.log_action") as audit,
    ):
        at.run()
        save_button = next(b for b in at.button if b.label == "Save this batch to the database")
        save_button.click().run()

    assert not at.exception
    assert save_batch.call_count == (0 if service_unavailable else 1)

    if expected_error is None:
        assert [message.value for message in at.success] == ["Saved batch fixture-batch"]
        assert not at.error
        assert at.session_state["batch_id"] == "fixture-batch"
        assert save_batch.call_args.args[:3] == (service_client, actor, "sample.txt")
        assert save_batch.call_args.args[:3] == (service_client, actor, "sample.txt")
        audit.assert_not_called()
    else:
        assert [message.value for message in at.error] == [expected_error]
        assert not at.success
        assert "batch_id" not in at.session_state
        audit.assert_not_called()
