"""Workflow-level regression tests covering scenarios the main unit suite
doesn't naturally exercise: password-auth flows, login outages, and
concurrent alert saves. These are the categories repeatedly flagged by
external workflow review as gaps between "unit tests pass" and "the app
is safe for real users."""

from unittest.mock import MagicMock

import pytest

from logsentinel.accounts import authenticate, create_account
from logsentinel.alerts import save_alerts_atomic
from logsentinel.auth import can, resolve_current_user
from logsentinel.detection.rules import Alert


def _alert(ip="198.51.100.7", rule="brute_force"):
    return Alert(
        ip=ip,
        rule=rule,
        severity="high",
        detail="test",
        evidence_timestamps=(),
    )


# ---- Password-auth role resolution, end to end ----


def test_password_analyst_can_upload_logs_and_triage_alerts():
    """A password-authenticated analyst account should have the exact same
    permissions as a Google-authenticated analyst — role resolution must
    not depend on login method."""
    user = resolve_current_user(
        google_logged_in=False,
        google_email=None,
        session_email="analyst@example.com",
        session_role="analyst",
        admins=[],
        analysts=[],
    )
    assert user is not None
    assert can(user.role, "upload_logs")
    assert can(user.role, "triage_alerts")
    assert not can(user.role, "manage_rules")


def test_password_admin_can_manage_rules():
    user = resolve_current_user(
        google_logged_in=False,
        google_email=None,
        session_email="admin@example.com",
        session_role="admin",
        admins=[],
        analysts=[],
    )
    assert user is not None
    assert can(user.role, "manage_rules")
    assert can(user.role, "manage_users")


def test_password_viewer_cannot_upload_or_manage_anything():
    user = resolve_current_user(
        google_logged_in=False,
        google_email=None,
        session_email="viewer@example.com",
        session_role="viewer",
        admins=[],
        analysts=[],
    )
    assert user is not None
    assert not can(user.role, "upload_logs")
    assert not can(user.role, "manage_rules")
    assert not can(user.role, "manage_users")


# ---- Login outage handling ----


def test_authenticate_raises_on_db_outage_rather_than_returning_a_false_account():
    """If the database itself is unreachable, authenticate() must raise
    (so the UI's try/except can show a clear outage message) rather than
    silently returning None, which the UI would otherwise show as 'invalid
    email or password' — misleading during a real outage."""
    client = MagicMock()
    client.table.return_value.select.return_value.eq.return_value.execute.side_effect = (
        Exception("connection refused")
    )
    with pytest.raises(Exception, match="connection refused"):
        authenticate(client, "user@example.com", "whatever")


def test_create_account_raises_on_db_outage_rather_than_a_generic_valueerror():
    """A genuine outage during signup must NOT be mistaken for a validation
    error (duplicate email, bad format) — the UI distinguishes these by
    exception type, so create_account must preserve that distinction."""
    client = MagicMock()
    client.table.return_value.select.return_value.eq.return_value.execute.side_effect = (
        Exception("network timeout")
    )
    with pytest.raises(Exception, match="network timeout"):
        create_account(client, "user@example.com", "a-real-password")


# ---- Concurrent / repeated alert saves ----


def test_concurrent_save_attempts_only_one_succeeds():
    """Simulates two 'sessions' racing to save alerts for the same batch.
    The RPC is the real source of truth for this (Postgres enforces the
    primary-key claim), but at the Python layer we can at least verify
    that a second call reporting zero rows is treated as 'already saved',
    not as an error or a silent duplicate."""
    client = MagicMock()

    first_call = MagicMock()
    first_call.execute.return_value.data = 2
    second_call = MagicMock()
    second_call.execute.return_value.data = 0

    client.rpc.side_effect = [first_call, second_call]

    alerts = [_alert(), _alert(ip="2.2.2.2")]
    first_count = save_alerts_atomic(client, "batch-shared", alerts, "session_a@example.com")
    second_count = save_alerts_atomic(client, "batch-shared", alerts, "session_b@example.com")

    assert first_count == 2
    assert second_count == 0  # the "loser" of the race, not an error


def test_save_alerts_atomic_propagates_rpc_errors_for_ui_to_handle():
    """If the RPC call itself fails (not just returns 0), the error must
    propagate so the UI's try/except can show a clear message, rather than
    being swallowed here and silently reported as success or 'already
    saved'."""
    client = MagicMock()
    client.rpc.return_value.execute.side_effect = Exception("db unavailable")

    with pytest.raises(Exception, match="db unavailable"):
        save_alerts_atomic(client, "batch-1", [_alert()], "a@example.com")
