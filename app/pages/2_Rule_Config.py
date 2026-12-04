"""Admin-only page to tune detection thresholds without editing code."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import streamlit as st  # noqa: E402

from logsentinel.auth import can, resolve_current_user  # noqa: E402
from logsentinel.rule_config import RuleConfig, get_rule_config, update_rule_config  # noqa: E402

brand_icon = str(Path(__file__).resolve().parents[1] / "assets" / "logsentinel-mark.png")
st.set_page_config(
    page_title="Rule Config — LogSentinel",
    page_icon=brand_icon,
    layout="centered",
)
st.logo(brand_icon)
st.title("Rule Configuration")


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

if not can(role, "manage_rules"):
    st.warning("Only admins can configure detection rules.")
    st.stop()

from logsentinel.db import get_service_client  # noqa: E402

try:
    sb_service_client = get_service_client(
        st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
    )
    current = get_rule_config(sb_service_client)
except Exception:
    st.error("Could not load rule configuration. Please try again shortly.")
    st.stop()

st.caption("Saved settings apply the next time a log batch is analyzed.")

if st.session_state.pop("rule_config_saved", False):
    st.success("Configuration saved.")

with st.form("rule_config_form"):
    brute_force_threshold = st.number_input(
        "Failed logins per IP",
        min_value=1,
        max_value=100,
        value=current.brute_force_threshold,
        help="Minimum HTTP 401 responses on login paths in one window to flag brute force.",
    )
    scan_threshold = st.number_input(
        "Distinct sensitive paths per IP",
        min_value=1,
        max_value=50,
        value=current.scan_threshold,
        help="Minimum distinct sensitive paths requested in one window to flag scanning.",
    )
    window_seconds = st.number_input(
        "Detection window (seconds)",
        min_value=10,
        max_value=3600,
        value=current.window_seconds,
        help="Both rules group requests into fixed windows of this length.",
    )
    submitted = st.form_submit_button("Save configuration")

if submitted:
    try:
        new_config = RuleConfig(
            brute_force_threshold=int(brute_force_threshold),
            scan_threshold=int(scan_threshold),
            window_seconds=int(window_seconds),
        )
        update_rule_config(sb_service_client, new_config, current_user.email)

        from logsentinel.audit import log_action

        log_action(
            sb_service_client,
            current_user.email,
            "update_rule_config",
            (
                f"bf={new_config.brute_force_threshold} "
                f"scan={new_config.scan_threshold} win={new_config.window_seconds}"
            ),
        )
        st.session_state["rule_config_saved"] = True
        st.rerun()
    except ValueError as exc:
        st.error(str(exc))

with st.expander("Saved settings as JSON"):
    st.json(
        {
            "brute_force_threshold": current.brute_force_threshold,
            "scan_threshold": current.scan_threshold,
            "window_seconds": current.window_seconds,
        }
    )
