"""Admin-only view of the append-only audit log."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from logsentinel.audit import list_audit_log  # noqa: E402
from logsentinel.auth import can, resolve_current_user  # noqa: E402

brand_icon = str(Path(__file__).resolve().parents[1] / "assets" / "logsentinel-mark.png")
st.set_page_config(page_title="Audit Log — LogSentinel", page_icon=brand_icon, layout="wide")
st.logo(brand_icon)
st.title("Audit Log")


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

if not can(role, "manage_users"):
    st.warning("Only admins can view the audit log.")
    st.stop()

from logsentinel.db import get_service_client  # noqa: E402

try:
    sb_service_client = get_service_client(
        st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
    )
    entries = list_audit_log(sb_service_client, limit=200)
except Exception:
    st.error("Could not load the audit log. Please try again shortly.")
    st.stop()

if not entries:
    st.info("No audit entries yet.")
    st.stop()

st.caption(f"Showing the {len(entries)} most recent entries.")
df = pd.DataFrame(entries)[["created_at", "actor", "action", "details"]]
st.dataframe(df, use_container_width=True)
