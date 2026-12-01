from logsentinel.auth import can, get_role, resolve_current_user


def test_admin_and_analyst_resolution_is_case_insensitive():
    assert get_role("Boss@Example.com", admins=["boss@example.com"]) == "admin"
    assert get_role("a@example.com", analysts=["A@example.com"]) == "analyst"


def test_unknown_or_missing_email_is_viewer():
    assert get_role("nobody@example.com") == "viewer"
    assert get_role(None) == "viewer"


def test_admin_wins_if_email_is_in_both_lists():
    email = "x@example.com"
    assert get_role(email, admins=[email], analysts=[email]) == "admin"


def test_permissions():
    assert can("admin", "manage_rules")
    assert can("analyst", "triage_alerts")
    assert not can("viewer", "upload_logs")


def test_unknown_role_or_action_is_denied():
    assert not can("unknown-role", "view_dashboard")
    assert not can("admin", "launch_missiles")


def test_resolve_current_user_prefers_google_when_logged_in():
    user = resolve_current_user(
        google_logged_in=True,
        google_email="admin@example.com",
        session_email=None,
        session_role=None,
        admins=["admin@example.com"],
        analysts=[],
    )
    assert user is not None
    assert user.login_method == "google"
    assert user.role == "admin"


def test_resolve_current_user_falls_back_to_password_session():
    user = resolve_current_user(
        google_logged_in=False,
        google_email=None,
        session_email="user@example.com",
        session_role="viewer",
        admins=[],
        analysts=[],
    )
    assert user is not None
    assert user.login_method == "password"
    assert user.email == "user@example.com"
    assert user.role == "viewer"


def test_resolve_current_user_returns_none_when_nobody_logged_in():
    user = resolve_current_user(
        google_logged_in=False,
        google_email=None,
        session_email=None,
        session_role=None,
        admins=[],
        analysts=[],
    )
    assert user is None
