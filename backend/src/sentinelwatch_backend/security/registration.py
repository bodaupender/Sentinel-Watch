"""Installation-wide account registration policy for one backend host and its workers."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import HTTPException

from ..config import get_config
from ..models.user import UserRole


def authorized(user) -> bool:
    admin_id = get_config().auth.registration_admin_id.strip()
    return bool(admin_id and user.id == admin_id and user.role == UserRole.ADMIN)


def managed_creation_allowed() -> bool:
    # Pausing public signup must never restore global provisioning to unrelated
    # owners who registered on this installation.
    auth = get_config().auth
    return not (
        auth.self_registration_enabled
        or auth.registration_admin_id.strip()
        or auth.registration_policy_dir.strip()
    )


def delivery_ready() -> bool:
    mail = get_config().notifications
    return bool(
        mail.enabled
        and mail.worker_enabled
        and mail.provider == "brevo"
        and mail.email_provider_ready()
        and mail.brevo_api_key.strip()
    )


def _marker() -> Path:
    auth = get_config().auth
    directory = Path(auth.registration_policy_dir.strip())
    if (
        not auth.registration_admin_id.strip()
        or not directory.is_absolute()
        or not directory.is_dir()
    ):
        raise OSError("Private registration directory or administrator is missing")
    return directory / "sentinelwatch-signup.enabled"


def settings() -> dict:
    auth = get_config().auth
    # Existing env-only deployments retain their explicit opt-in. Once either
    # control is configured, a missing marker always means paused.
    managed = bool(auth.registration_admin_id.strip() or auth.registration_policy_dir.strip())
    available = True
    selected = not managed and auth.self_registration_enabled
    if managed:
        try:
            marker = _marker()
            if marker.is_symlink():
                raise OSError("Invalid registration marker")
            selected = marker.read_bytes() == auth.registration_admin_id.strip().encode()
        except FileNotFoundError:
            selected = False
        except OSError:
            available = False
    mail = delivery_ready()
    permitted = auth.self_registration_enabled
    return {
        "enabled": permitted and selected and mail,
        "selected": selected,
        "permitted": permitted,
        "storage_ready": managed and available,
        "delivery_configured": mail,
    }


def public_status() -> str:
    policy = settings()
    if not policy["permitted"] or not policy["selected"]:
        return "closed"
    return "open" if policy["enabled"] else "unavailable"


def set_enabled(enabled: bool) -> dict:
    current = settings()
    if enabled and not current["permitted"]:
        raise HTTPException(403, "Registration is disabled by server configuration.")
    if enabled and not current["delivery_configured"]:
        raise HTTPException(503, "Configure Brevo and the email worker first.")
    if not current["storage_ready"]:
        raise HTTPException(503, "Check the private registration directory.")
    try:
        marker = _marker()
        if not enabled:
            marker.unlink(missing_ok=True)
        else:
            # Atomic replacement keeps the policy consistent across workers.
            temporary = NamedTemporaryFile(dir=marker.parent, delete=False)
            path = Path(temporary.name)
            try:
                with temporary:
                    temporary.write(get_config().auth.registration_admin_id.strip().encode())
                os.replace(path, marker)
            finally:
                path.unlink(missing_ok=True)
    except OSError:
        raise HTTPException(
            503, "Cannot update registration. Check directory permissions."
        ) from None
    return settings()


def validate_password(password: str, username: str, email: str) -> None:
    value = password.strip().casefold()
    if (
        len(password.strip()) < 12
        or len(set(value)) < 5
        or value
        in {
            username.casefold(),
            email.casefold(),
            email.split("@")[0].casefold(),
            "123456789012",
            "1234567890123456",
            "qwertyuiopasdf",
            "password1234",
            "password123!",
            "password12345",
            "password123456",
            "sentinelwatch",
            "sentinelwatch123",
            "sentinelwatch123!",
            "administrator",
        }
    ):
        raise HTTPException(
            422, "Choose a unique passphrase of 12-128 characters, unrelated to your account."
        )
