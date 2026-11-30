"""Thin Streamlit UI. Keep all real logic in src/logsentinel."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from logsentinel.auth import can, get_role  # noqa: E402
from logsentinel.parser import parse_lines  # noqa: E402
from logsentinel.storage import hash_content

st.set_page_config(page_title="LogSentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ LogSentinel")


def _role_lists() -> tuple[list[str], list[str]]:
    try:
        roles = st.secrets["roles"]
        return list(roles.get("admins", [])), list(roles.get("analysts", []))
    except Exception:
        return [], []


if not getattr(st.user, "is_logged_in", False):
    st.info("Please sign in to continue.")
    st.button("Log in with Google", on_click=st.login, args=["google"])
    st.stop()

admins, analysts = _role_lists()
role = get_role(st.user.email, admins, analysts)

with st.sidebar:
    st.write(f"Signed in as **{st.user.email}**")
    st.write(f"Role: `{role}`")
    st.button("Log out", on_click=st.logout)

    st.divider()
    sb_client = None
    sb_service_client = None
    try:
        from logsentinel.db import check_connection, get_client, get_service_client

        sb_client = get_client(st.secrets["supabase"]["url"], st.secrets["supabase"]["anon_key"])
        sb_service_client = get_service_client(
            st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
        )
        ok, msg = check_connection(sb_client)
        st.write("Database:", "🟢 " + msg if ok else "🔴 " + msg)
    except Exception as exc:
        st.write("Database: 🔴", str(exc))

st.caption("Upload a web server access log to parse it.")

if not can(role, "upload_logs"):
    st.warning("Your role cannot upload logs. Ask an admin for analyst access.")
    st.stop()

uploaded = st.file_uploader("Nginx/Apache combined-format log file", type=["log", "txt"])

if uploaded is None:
    st.info("Upload a log file to get started. A sample is in sample_data/.")
    st.stop()

# Clear any stale batch_id from a previous upload whenever the uploaded
# file changes, so alerts can never attach to the wrong batch.


content_hash = hash_content(uploaded.getvalue())
if st.session_state.get("last_upload_hash") != content_hash:
    st.session_state.pop("batch_id", None)
    st.session_state["last_upload_hash"] = content_hash

if sb_client is None:
    st.error("Database connection unavailable. Cannot process uploads right now.")
    st.stop()

text = uploaded.getvalue().decode("utf-8", errors="replace")
entries, malformed = parse_lines(text.splitlines())

if entries and can(role, "upload_logs"):
    if st.button("Save this batch to the database"):
        from logsentinel.storage import save_batch

        batch_id = save_batch(sb_client, st.user.email, uploaded.name, entries, malformed)
        st.session_state["batch_id"] = batch_id
        st.success(f"Saved batch {batch_id}")

        from logsentinel.audit import log_action

        log_action(sb_service_client, st.user.email, "upload_batch", uploaded.name)

    from logsentinel.detection.rules import run_all_rules_with_config
    from logsentinel.rule_config import get_rule_config

    try:
        cfg = get_rule_config(sb_client)
    except Exception as exc:
        st.error(f"Could not load rule configuration, using defaults. ({exc})")
        from logsentinel.rule_config import RuleConfig

        cfg = RuleConfig(brute_force_threshold=5, scan_threshold=3, window_seconds=600)

    rule_alerts = run_all_rules_with_config(entries, cfg)

    if rule_alerts:
        st.warning(f"⚠️ {len(rule_alerts)} potential threat(s) detected in this batch.")
        alerts_saved_key = f"alerts_saved_for_{st.session_state.get('batch_id')}"

        if st.session_state.get(alerts_saved_key):
            st.info("Alerts already saved for this batch.")
        elif st.button("Save alerts to the database"):
            if "batch_id" not in st.session_state:
                st.error("Save the batch first, then save alerts.")
            else:
                from logsentinel.alerts import save_alerts
                from logsentinel.audit import log_action

                count = save_alerts(
                    sb_service_client, st.session_state["batch_id"], rule_alerts, st.user.email
                )
                st.success(f"Saved {count} alert(s).")
                log_action(sb_service_client, st.user.email, "save_alerts", f"{count} alerts")
                st.session_state[alerts_saved_key] = True

col1, col2 = st.columns(2)
col1.metric("Parsed lines", len(entries))
col2.metric("Malformed lines", malformed)

if entries:
    df = pd.DataFrame([e.__dict__ for e in entries])
    st.dataframe(df.head(100))
else:
    st.warning("No valid log lines found.")
