"""Alert triage dashboard. Lists alerts, lets analysts/admins change status."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from logsentinel.alerts import list_alerts, update_alert_status  # noqa: E402
from logsentinel.auth import can, resolve_current_user  # noqa: E402

brand_icon = str(Path(__file__).resolve().parents[1] / "assets" / "logsentinel-mark.png")
st.set_page_config(page_title="Alerts — LogSentinel", page_icon=brand_icon, layout="wide")
st.logo(brand_icon)
st.title("Alert Triage")


def _role_lists() -> tuple[list[str], list[str]]:
    try:
        roles = st.secrets["roles"]
        return list(roles.get("admins", [])), list(roles.get("analysts", []))
    except Exception:
        return [], []


admins, analysts = _role_lists()
current_user = resolve_current_user(
    google_logged_in=getattr(st.user, "is_logged_in", False),
    google_email=getattr(st.user, "email", None),
    session_email=st.session_state.get("auth_email"),
    session_role=st.session_state.get("auth_role"),
    admins=admins,
    analysts=analysts,
)

if current_user is None:
    st.info("Please sign in to continue.")
    st.button("Log in with Google", on_click=st.login, args=["google"])
    st.caption("Or sign in / sign up from the main page.")
    st.stop()

role = current_user.role

with st.sidebar:
    st.write(f"Signed in as **{current_user.email}**")
    st.write(f"Role: `{role}`")
    if current_user.login_method == "google":
        st.button("Log out", on_click=st.logout)
    else:
        if st.button("Log out"):
            st.session_state.pop("auth_email", None)
            st.session_state.pop("auth_role", None)
            st.rerun()

if not can(role, "triage_alerts"):
    st.warning("Your role cannot triage alerts. Ask an admin for analyst access.")
    st.stop()

from logsentinel.db import get_service_client  # noqa: E402

status_col, _ = st.columns([1, 2])
status_filter = status_col.selectbox(
    "Status",
    ["All", "open", "investigating", "resolved"],
    format_func=str.title,
)
filter_value = None if status_filter == "All" else status_filter

try:
    sb_service_client = get_service_client(
        st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
    )
    alerts = list_alerts(sb_service_client, status=filter_value)
except Exception:
    st.error("Could not load alerts. Please try again shortly.")
    st.stop()

if not alerts:
    st.info("No alerts match this filter.")
    st.stop()

st.caption(f"{len(alerts)} shown · Newest first")

rule_labels = {
    "brute_force": "Brute force",
    "scan": "Scanning",
    "sqli": "SQL injection",
}

for alert in alerts:
    rule = alert["rule"]
    rule_label = rule_labels.get(rule, rule.replace("_", " ").capitalize())
    severity = f"{alert['severity'].title()} severity"
    status = alert["status"].title()
    created = pd.to_datetime(alert.get("created_at"), utc=True, errors="coerce")
    created_label = (
        created.strftime("%d %b %Y, %H:%M:%S UTC") if pd.notna(created) else "Time unavailable"
    )

    with st.expander(
        f"**{rule_label}** · {alert['ip']} · {severity} · {status} · {created_label}"
    ):
        st.write(f"**Detail:** {alert['detail']}")
        st.write(f"**Created:** {alert['created_at']}")
        st.write(f"**Created by:** {alert.get('created_by', 'unknown')}")

        col1, col2, col3 = st.columns(3)
        if col1.button("Mark investigating", key=f"inv_{alert['id']}"):
            update_alert_status(sb_service_client, alert["id"], "investigating")
            from logsentinel.audit import log_action
            log_action(
                sb_service_client, current_user.email, "update_alert_status",
                f"{alert['id']} -> investigating",
            )
            st.rerun()
        if col2.button("Mark resolved", key=f"res_{alert['id']}"):
            update_alert_status(sb_service_client, alert["id"], "resolved")
            from logsentinel.audit import log_action
            log_action(
                sb_service_client, current_user.email, "update_alert_status",
                f"{alert['id']} -> resolved",
            )
            st.rerun()
        if col3.button("Reopen", key=f"open_{alert['id']}"):
            update_alert_status(sb_service_client, alert["id"], "open")
            from logsentinel.audit import log_action
            log_action(
                sb_service_client, current_user.email, "update_alert_status",
                f"{alert['id']} -> open",
            )
            st.rerun()

st.divider()
st.subheader("Summary")
df = pd.DataFrame(alerts)
status_counts = df["status"].value_counts()
st.bar_chart(status_counts)
