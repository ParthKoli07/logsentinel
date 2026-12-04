"""Thin Streamlit UI. Keep all real logic in src/logsentinel."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from logsentinel.auth import can, resolve_current_user  # noqa: E402
from logsentinel.parser import parse_lines  # noqa: E402
from logsentinel.storage import hash_content

brand_icon = str(Path(__file__).resolve().parent / "assets" / "logsentinel-mark.png")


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

st.set_page_config(
    page_title="LogSentinel",
    page_icon=brand_icon,
    layout="centered" if current_user is None else "wide",
)
st.logo(brand_icon)
st.title("LogSentinel" if current_user is None else "Upload Logs")

if current_user is None:
    st.caption("Web server log analysis and alert triage")

    from logsentinel.accounts import authenticate, create_account
    from logsentinel.db import get_service_client

    tab_login, tab_signup, tab_google = st.tabs(["Log in", "Sign up", "Google"])

    try:
        service_client = get_service_client(
            st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
        )
    except Exception:
        service_client = None

    with tab_login:
        if service_client is None:
            st.error("Email/password login is unavailable right now. Try Google instead.")
        else:
            with st.form("login_form"):
                login_email = st.text_input("Email")
                login_password = st.text_input("Password", type="password")
                login_submitted = st.form_submit_button("Log in")
                if login_submitted:
                    try:
                        account = authenticate(service_client, login_email, login_password)
                    except Exception:
                        account = None
                        st.error("Login is temporarily unavailable. Please try again shortly.")
                    else:
                        if account is None:
                            st.error("Invalid email or password.")
                        else:
                            st.session_state["auth_email"] = account.email
                            st.session_state["auth_role"] = account.role
                            st.rerun()

    with tab_signup:
        if service_client is None:
            st.error("Sign up is unavailable right now. Try Google instead.")
        else:
            with st.form("signup_form"):
                signup_email = st.text_input("Email", key="signup_email")
                signup_password = st.text_input(
                    "Password (min 8 characters)", type="password", key="signup_password"
                )
                signup_submitted = st.form_submit_button("Create account")
                if signup_submitted:
                    try:
                        account = create_account(service_client, signup_email, signup_password)
                    except ValueError as exc:
                        st.error(str(exc))
                    except Exception:
                        st.error("Sign up is temporarily unavailable. Please try again shortly.")
                    else:
                        st.session_state["auth_email"] = account.email
                        st.session_state["auth_role"] = account.role
                        st.success("Account created.")
                        st.rerun()

    with tab_google:
        st.button("Log in with Google", on_click=st.login, args=["google"])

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

    st.divider()
    sb_client = None
    sb_service_client = None
    try:
        from logsentinel.db import check_connection, get_client, get_service_client

        sb_client = get_client(st.secrets["supabase"]["url"], st.secrets["supabase"]["anon_key"])
        sb_service_client = get_service_client(
            st.secrets["supabase"]["url"], st.secrets["supabase"]["service_key"]
        )
        ok, _ = check_connection(sb_client)
        st.caption("Database API responded" if ok else "Database connection check failed")
    except Exception:
        st.caption("Database connection check failed")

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

st.subheader("Batch summary")
parsed_col, malformed_col = st.columns(2)
parsed_col.metric("Parsed lines", len(entries))
malformed_col.metric("Malformed lines", malformed)

if entries and can(role, "upload_logs"):
    if st.button("Save this batch to the database"):
        if sb_service_client is None:
            st.error("Database write access unavailable right now. Please try again shortly.")
        else:
            from logsentinel.storage import save_batch

            try:
                batch_id = save_batch(
                    sb_service_client, current_user.email, uploaded.name, entries, malformed
                )
            except Exception:
                st.error("Could not save this batch. Please try again shortly.")
            else:
                st.session_state["batch_id"] = batch_id
                st.success(f"Saved batch {batch_id}")


    from logsentinel.detection.rules import run_all_rules_with_config
    from logsentinel.rule_config import RuleConfig, get_rule_config

    cfg = RuleConfig(brute_force_threshold=5, scan_threshold=3, window_seconds=600)
    if sb_service_client is not None:
        try:
            cfg = get_rule_config(sb_service_client)
        except Exception:
            st.error("Could not load rule configuration. Using built-in defaults.")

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
                from logsentinel.alerts import save_alerts_atomic

                if sb_service_client is None:
                    st.error(
                        "Database write access unavailable right now. Please try again shortly."
                    )
                else:
                    from logsentinel.alerts import save_alerts_atomic

                    try:
                        count = save_alerts_atomic(
                            sb_service_client,
                            st.session_state["batch_id"],
                            rule_alerts,
                            current_user.email,
                        )
                    except Exception:
                        st.error("Could not save alerts. Please try again shortly.")
                    else:
                        if count == 0:
                            st.info("Alerts already saved for this batch.")
                        else:
                            st.success(f"Saved {count} alert(s).")
                        st.session_state[alerts_saved_key] = True

if entries:
    st.subheader("Log preview")
    df = pd.DataFrame([e.__dict__ for e in entries])
    st.dataframe(df.head(100), hide_index=True)
    if len(df) > 100:
        st.caption("Showing the first 100 parsed lines.")
else:
    st.warning("No valid log lines found.")
