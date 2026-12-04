"""Persist parsed log batches and their audit entries to Supabase."""

from __future__ import annotations

import hashlib
from typing import Any

from logsentinel.parser import LogEntry


def save_batch(
    client: Any,
    uploaded_by: str,
    filename: str,
    entries: list[LogEntry],
    malformed_lines: int,
) -> str:
    """Save the batch, parsed rows, and upload audit entry in one transaction."""
    rows = [
        {
            "ip": entry.ip,
            "ts": entry.timestamp.isoformat(),
            "method": entry.method,
            "path": entry.path,
            "status": entry.status,
            "size": entry.size,
            "user_agent": entry.user_agent,
        }
        for entry in entries
    ]

    batch_id = client.rpc(
        "save_log_batch_atomic",
        {
            "p_uploaded_by": uploaded_by,
            "p_filename": filename,
            "p_entries": rows,
            "p_malformed_lines": malformed_lines,
        },
    ).execute().data

    if not isinstance(batch_id, str) or not batch_id:
        raise RuntimeError("Upload did not return a batch ID.")
    return batch_id


def hash_content(data: bytes) -> str:
    """Return the stable content hash used to identify uploads."""
    return hashlib.sha256(data).hexdigest()
