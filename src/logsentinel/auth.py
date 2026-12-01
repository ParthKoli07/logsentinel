"""Role resolution. Temporary email-based mapping; moves to the database later."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

ROLES = ("viewer", "analyst", "admin")

_PERMISSIONS = {
    "viewer": {"view_dashboard"},
    "analyst": {"view_dashboard", "triage_alerts", "upload_logs"},
    "admin": {"view_dashboard", "triage_alerts", "upload_logs", "manage_rules", "manage_users"},
}


def get_role(
    email: str | None,
    admins: Iterable[str] = (),
    analysts: Iterable[str] = (),
) -> str:
    """Return the role for an email. Unknown or missing emails get 'viewer'."""
    if not email:
        return "viewer"
    normalized = email.strip().lower()
    if normalized in {a.strip().lower() for a in admins}:
        return "admin"
    if normalized in {a.strip().lower() for a in analysts}:
        return "analyst"
    return "viewer"


def can(role: str, action: str) -> bool:
    """Return True if the role is allowed to perform the action."""
    return action in _PERMISSIONS.get(role, set())


@dataclass(frozen=True)
class CurrentUser:
    email: str
    role: str
    login_method: str  # "google" or "password"


def resolve_current_user(
    google_logged_in: bool,
    google_email: str | None,
    session_email: str | None,
    session_role: str | None,
    admins: list[str],
    analysts: list[str],
) -> CurrentUser | None:
    """Figure out who's logged in and via which method, applying the same
    role resolution regardless of path. Google users get their role from
    the admins/analysts lists (as before); email/password users get the
    role stored on their account at signup/creation time."""
    if google_logged_in and google_email:
        return CurrentUser(
            email=google_email,
            role=get_role(google_email, admins, analysts),
            login_method="google",
        )
    if session_email and session_role:
        return CurrentUser(email=session_email, role=session_role, login_method="password")
    return None
