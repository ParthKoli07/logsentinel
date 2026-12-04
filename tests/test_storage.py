from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from logsentinel.parser import LogEntry
from logsentinel.storage import save_batch


def _entry(ip="203.0.113.5"):
    return LogEntry(
        ip=ip,
        user=None,
        timestamp=datetime(2026, 11, 21, 9, 0, 0, tzinfo=timezone.utc),
        method="GET",
        path="/",
        protocol="HTTP/1.1",
        status=200,
        size=100,
        referrer=None,
        user_agent="pytest",
    )


def test_save_batch_sends_entries_in_one_rpc():
    client = MagicMock()
    client.rpc.return_value.execute.return_value.data = "batch-123"

    batch_id = save_batch(client, "a@example.com", "sample.log", [_entry()], malformed_lines=1)

    assert batch_id == "batch-123"
    client.rpc.assert_called_once_with(
        "save_log_batch_atomic",
        {
            "p_uploaded_by": "a@example.com",
            "p_filename": "sample.log",
            "p_entries": [
                {
                    "ip": "203.0.113.5",
                    "ts": "2026-11-21T09:00:00+00:00",
                    "method": "GET",
                    "path": "/",
                    "status": 200,
                    "size": 100,
                    "user_agent": "pytest",
                }
            ],
            "p_malformed_lines": 1,
        },
    )
    client.table.assert_not_called()


def test_save_batch_accepts_empty_entries():
    client = MagicMock()
    client.rpc.return_value.execute.return_value.data = "batch-456"

    batch_id = save_batch(client, "a@example.com", "empty.log", [], malformed_lines=0)

    assert batch_id == "batch-456"
    assert client.rpc.call_args.args[1]["p_entries"] == []


def test_save_batch_requires_batch_id():
    client = MagicMock()
    client.rpc.return_value.execute.return_value.data = None

    with pytest.raises(RuntimeError, match="Upload did not return a batch ID"):
        save_batch(client, "a@example.com", "sample.log", [_entry()], malformed_lines=0)

def test_hash_content_is_deterministic():
    from logsentinel.storage import hash_content

    data = b"same bytes"
    assert hash_content(data) == hash_content(data)


def test_hash_content_differs_for_different_bytes():
    from logsentinel.storage import hash_content

    assert hash_content(b"file A content") != hash_content(b"file B content")


def test_hash_content_same_for_identical_bytes_different_calls():
    from logsentinel.storage import hash_content

    a = hash_content(b"identical content, same filename or not")
    b = hash_content(b"identical content, same filename or not")
    assert a == b
