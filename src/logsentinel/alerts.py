"""Persisting and retrieving detection alerts via Supabase."""

from __future__ import annotations

from typing import Any

from logsentinel.detection.rules import Alert

_VALID_STATUSES = ("open", "investigating", "resolved")


def save_alerts(
    client: Any,
    batch_id: str,
    alerts: list[Alert],
    created_by: str,
) -> int:
    """Insert a list of rule-based alerts tied to a log batch. Returns the
    number of alerts inserted. If alerts already exist for this batch_id,
    does nothing and returns 0, rather than inserting duplicates — this
    protects against double-saves from a different session or a page
    reload, not just repeat clicks within one session."""
    if not alerts:
        return 0

    existing = client.table("alerts").select("id").eq("batch_id", batch_id).limit(1).execute()
    if existing.data:
        return 0

    rows = [
        {
            "batch_id": batch_id,
            "ip": a.ip,
            "rule": a.rule,
            "severity": a.severity,
            "detail": a.detail,
            "created_by": created_by,
        }
        for a in alerts
    ]
    client.table("alerts").insert(rows).execute()
    return len(rows)


def list_alerts(client: Any, status: str | None = None) -> list[dict]:
    """Fetch alerts, newest first. Optionally filter by status."""
    query = client.table("alerts").select("*").order("created_at", desc=True)
    if status:
        query = query.eq("status", status)
    result = query.execute()
    return result.data


def update_alert_status(client: Any, alert_id: str, new_status: str) -> None:
    """Move an alert through open -> investigating -> resolved."""
    if new_status not in _VALID_STATUSES:
        raise ValueError(f"invalid status: {new_status!r}, must be one of {_VALID_STATUSES}")
    client.table("alerts").update({"status": new_status}).eq("id", alert_id).execute()

def save_alerts_atomic(client: Any, batch_id: str, alerts: list[Alert], created_by: str) -> int:
    """Atomically claim this batch, insert all alerts, and write the audit
    entry in one database transaction via a Postgres function. This closes
    two gaps a plain check-then-insert from Python can't: a race between
    two concurrent saves of the same batch, and alerts succeeding while
    their audit entry fails to write."""
    if not alerts:
        return 0

    payload = [
        {"ip": a.ip, "rule": a.rule, "severity": a.severity, "detail": a.detail}
        for a in alerts
    ]
    result = client.rpc(
        "save_alerts_atomic",
        {"p_batch_id": batch_id, "p_alerts": payload, "p_created_by": created_by},
    ).execute()
    return result.data or 0
