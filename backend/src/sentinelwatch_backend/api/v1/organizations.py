"""Organization inventory and membership administration endpoints."""

import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_config
from ...database import get_db
from ...models import (
    InvitationStatus,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from ...models.audit import AuditActorType
from ...models.user import UserRole, UserStatus
from ...notifications.service import (
    consume_one_time_token,
    create_one_time_token,
    invalidate_purpose_tokens,
    notify_org_admins,
    queue_account_notification,
    queue_email_to_address,
    refresh_invitation_status,
)
from ...notifications.templates import safe_url
from ...auth import hash_password
from ...security.audit import record_audit_event
from ..deps import get_current_user, get_current_organization_admin

router = APIRouter(prefix="/organizations", tags=["organizations"])


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)


class MemberChange(BaseModel):
    user_id: str
    role: str = "viewer"


class MemberRoleChange(BaseModel):
    role: str


class InvitationCreate(BaseModel):
    email: EmailStr
    role: str = "viewer"


class InvitationAccept(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    username: str | None = Field(default=None, min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    full_name: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, min_length=12, max_length=128)


def _invitation_view(invitation: OrganizationInvitation, now: datetime) -> dict:
    expires = invitation.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return {
        "id": invitation.id,
        "organization_id": invitation.organization_id,
        "email": invitation.email,
        "role": invitation.role,
        "status": invitation.status,
        "invited_by": invitation.invited_by,
        "expires_at": invitation.expires_at,
        "accepted_at": invitation.accepted_at,
        "revoked_at": invitation.revoked_at,
        "last_sent_at": invitation.last_sent_at,
        "created_at": invitation.created_at,
        "expired": expires <= now,
    }


async def _send_invitation_email(db: AsyncSession, invitation: OrganizationInvitation, organization_name: str, inviter_name: str):
    config = get_config().notifications
    raw, token_row = await create_one_time_token(
        db,
        purpose="invitation",
        email=invitation.email,
        expires_minutes=max(1, int((invitation.expires_at - datetime.now(timezone.utc)).total_seconds() // 60)),
        meta={"invitation_id": invitation.id, "organization_id": invitation.organization_id, "role": invitation.role},
    )
    invite_url = safe_url(config.frontend_url, "/invitations/accept", {"token": raw})
    invitation.last_sent_at = datetime.now(timezone.utc)
    await queue_email_to_address(
        db,
        to_email=invitation.email,
        kind="invitation",
        category="organization",
        context={
            "organization_name": organization_name,
            "role": invitation.role,
            "message": (
                f"{inviter_name} invited you to join {organization_name} as {invitation.role}. "
                "Accept the invitation to create or link your SentinelWatch account."
            ),
            "action_url": invite_url,
            "action_label": "Accept invitation",
            "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "security_notice": "If you were not expecting this invitation, ignore this email.",
        },
        idempotency_key=f"invitation|{invitation.id}|{token_row.token_hash[:24]}",
        organization_id=invitation.organization_id,
    )
    return raw, token_row


@router.post("/invitations/accept")
async def accept_invitation(
    payload: InvitationAccept,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Accept an emailed invitation, creating the account if needed."""
    now = datetime.now(timezone.utc)
    token_row = await consume_one_time_token(db, purpose="invitation", raw_token=payload.token)
    if token_row is None:
        raise HTTPException(status_code=400, detail="Invalid or expired invitation")
    invitation_id = (token_row.meta or {}).get("invitation_id")
    invitation = await db.get(OrganizationInvitation, invitation_id) if invitation_id else None
    if invitation is None or invitation.status == InvitationStatus.REVOKED.value:
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired invitation")
    if invitation.status == InvitationStatus.ACCEPTED.value:
        await db.commit()
        raise HTTPException(status_code=409, detail="Invitation was already accepted")
    if refresh_invitation_status(invitation):
        await db.commit()
        raise HTTPException(status_code=400, detail="Invitation has expired")
    if invitation.email.lower() != token_row.email.lower():
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired invitation")

    organization = await db.get(Organization, invitation.organization_id)
    if organization is None:
        await db.commit()
        raise HTTPException(status_code=404, detail="Organization not found")
    try:
        membership_role = OrganizationRole(invitation.role)
    except ValueError:
        await db.commit()
        raise HTTPException(status_code=400, detail="Invitation role is invalid") from None

    user = await db.scalar(select(User).where(func.lower(User.email) == invitation.email.lower()))
    if user is None:
        if not payload.username or not payload.password:
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="A username and a password of at least 12 characters are required for a new account",
            )
        username = payload.username.strip()
        if await db.scalar(select(User.id).where(func.lower(User.username) == username.lower())):
            await db.commit()
            raise HTTPException(status_code=409, detail="Username already exists")
        account_role = {
            OrganizationRole.ADMIN: UserRole.ADMIN,
            OrganizationRole.ANALYST: UserRole.ANALYST,
            OrganizationRole.VIEWER: UserRole.VIEWER,
        }.get(membership_role, UserRole.VIEWER)
        user = User(
            username=username,
            email=invitation.email.lower(),
            full_name=(payload.full_name or "").strip() or None,
            password_hash=hash_password(payload.password),
            role=account_role,
            status=UserStatus.ACTIVE,
            email_verified_at=now,
        )
        db.add(user)
        await db.flush()
    elif not user.is_active:
        await db.commit()
        raise HTTPException(status_code=403, detail="This account is disabled")

    existing = await db.scalar(
        select(OrganizationMembership.id).where(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.user_id == user.id,
        )
    )
    if existing is None:
        db.add(OrganizationMembership(organization_id=organization.id, user_id=user.id, role=membership_role))
    invitation.status = InvitationStatus.ACCEPTED.value
    invitation.accepted_at = now

    await queue_account_notification(
        db,
        user=user,
        kind="membership_added",
        context={
            "organization_name": organization.name,
            "role": membership_role.value,
            "username": user.username,
            "message": f"You are now a member of {organization.name} as {membership_role.value}.",
            "occurred_at": now.isoformat(timespec="seconds"),
        },
        idempotency_key=f"invitation_accepted_welcome|{invitation.id}|{user.id}",
        organization_id=organization.id,
        severity="medium",
        in_app_body=f"Welcome to {organization.name} as {membership_role.value}.",
    )
    await notify_org_admins(
        db,
        organization_id=organization.id,
        kind="organization_notice",
        context={
            "organization_name": organization.name,
            "message": f"{user.username} ({user.email}) accepted the invitation and joined as {membership_role.value}.",
            "occurred_at": now.isoformat(timespec="seconds"),
        },
        idempotency_base=f"invitation_accepted_admin|{invitation.id}",
        exclude_user_ids={user.id},
    )
    record_audit_event(
        db,
        action="organization.invitation_accepted",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=user.id,
        actor_name=user.username,
        resource_type="invitation",
        resource_id=invitation.id,
        details={"role": membership_role.value},
        request=http_request,
    )
    await db.commit()
    return {
        "accepted": True,
        "organization_id": organization.id,
        "role": membership_role.value,
        "user_id": user.id,
    }


@router.get("/{organization_id}/invitations", response_model=list[dict])
async def list_invitations(
    organization_id: str,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    now = datetime.now(timezone.utc)
    rows = (
        await db.execute(
            select(OrganizationInvitation)
            .where(OrganizationInvitation.organization_id == organization.id)
            .order_by(OrganizationInvitation.created_at.desc())
        )
    ).scalars().all()
    changed = False
    for row in rows:
        changed = refresh_invitation_status(row) or changed
    if changed:
        await db.commit()
    return [_invitation_view(row, now) for row in rows]


@router.post("/{organization_id}/invitations", response_model=dict, status_code=status.HTTP_201_CREATED)
async def create_invitation(
    organization_id: str,
    payload: InvitationCreate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    email = str(payload.email).strip().lower()
    try:
        role = OrganizationRole(payload.role.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Role must be admin, analyst, or viewer") from None
    if role == OrganizationRole.OWNER:
        raise HTTPException(status_code=400, detail="Owner role cannot be granted by invitation")
    existing_user = await db.scalar(select(User).where(func.lower(User.email) == email))
    if existing_user is not None:
        existing_member = await db.scalar(
            select(OrganizationMembership.id).where(
                OrganizationMembership.organization_id == organization.id,
                OrganizationMembership.user_id == existing_user.id,
            )
        )
        if existing_member:
            raise HTTPException(status_code=409, detail="User is already a member")
    pending = await db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.organization_id == organization.id,
            func.lower(OrganizationInvitation.email) == email,
            OrganizationInvitation.status == InvitationStatus.PENDING.value,
        ).limit(1)
    )
    if pending is not None and not refresh_invitation_status(pending):
        raise HTTPException(status_code=409, detail="An active invitation already exists for this email")
    now = datetime.now(timezone.utc)
    invitation = OrganizationInvitation(
        organization_id=organization.id,
        email=email,
        role=role.value,
        invited_by=current_user.id,
        status=InvitationStatus.PENDING.value,
        expires_at=now + timedelta(hours=get_config().notifications.invitation_expire_hours),
    )
    db.add(invitation)
    await db.flush()
    await _send_invitation_email(db, invitation, organization.name, current_user.username)
    record_audit_event(
        db,
        action="organization.invitation_created",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="invitation",
        resource_id=invitation.id,
        details={"role": role.value},
        request=http_request,
    )
    await db.commit()
    await db.refresh(invitation)
    return _invitation_view(invitation, now)


@router.post("/{organization_id}/invitations/{invitation_id}/resend", response_model=dict)
async def resend_invitation(
    organization_id: str,
    invitation_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    invitation = await db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.organization_id == organization.id,
        )
    )
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if invitation.status == InvitationStatus.ACCEPTED.value:
        raise HTTPException(status_code=409, detail="Invitation was already accepted")
    if invitation.status == InvitationStatus.REVOKED.value:
        raise HTTPException(status_code=409, detail="Invitation was revoked")
    await invalidate_purpose_tokens(
        db, purpose="invitation", email=invitation.email, meta_match={"invitation_id": invitation.id}
    )
    now = datetime.now(timezone.utc)
    invitation.expires_at = now + timedelta(hours=get_config().notifications.invitation_expire_hours)
    invitation.status = InvitationStatus.PENDING.value
    await _send_invitation_email(db, invitation, organization.name, current_user.username)
    record_audit_event(
        db,
        action="organization.invitation_resent",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="invitation",
        resource_id=invitation.id,
        details={"role": invitation.role},
        request=http_request,
    )
    await db.commit()
    await db.refresh(invitation)
    return _invitation_view(invitation, now)


@router.delete("/{organization_id}/invitations/{invitation_id}", response_model=dict)
async def revoke_invitation(
    organization_id: str,
    invitation_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    invitation = await db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.organization_id == organization.id,
        )
    )
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if invitation.status == InvitationStatus.ACCEPTED.value:
        raise HTTPException(status_code=409, detail="Invitation was already accepted")
    invitation.status = InvitationStatus.REVOKED.value
    invitation.revoked_at = datetime.now(timezone.utc)
    await invalidate_purpose_tokens(
        db, purpose="invitation", email=invitation.email, meta_match={"invitation_id": invitation.id}
    )
    record_audit_event(
        db,
        action="organization.invitation_revoked",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="invitation",
        resource_id=invitation.id,
        details={"role": invitation.role},
        request=http_request,
    )
    await db.commit()
    return _invitation_view(invitation, datetime.now(timezone.utc))


def _slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80] or "organization"
    return f"{base}-{secrets.token_hex(4)}"


@router.get("", response_model=list[dict])
async def list_organizations(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(Organization, OrganizationMembership.role)
        .join(OrganizationMembership, OrganizationMembership.organization_id == Organization.id)
        .where(OrganizationMembership.user_id == current_user.id)
        .order_by(Organization.name)
    )
    return [
        {"id": organization.id, "name": organization.name, "slug": organization.slug,
         "role": role.value if hasattr(role, "value") else role}
        for organization, role in result.all()
    ]


@router.post("", response_model=dict, status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = Organization(name=payload.name.strip(), slug=_slug(payload.name))
    membership = OrganizationMembership(
        organization=organization, user=current_user, role=OrganizationRole.OWNER
    )
    db.add_all([organization, membership])
    await db.commit()
    await db.refresh(organization)
    return {"id": organization.id, "name": organization.name, "slug": organization.slug, "role": "owner"}


@router.get("/{organization_id}/members", response_model=list[dict])
async def list_members(
    organization_id: str,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    result = await db.execute(
        select(User, OrganizationMembership.role)
        .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .where(OrganizationMembership.organization_id == organization.id)
        .order_by(User.username)
    )
    return [
        {"id": user.id, "username": user.username, "email": user.email,
         "full_name": user.full_name, "role": role.value if hasattr(role, "value") else role}
        for user, role in result.all()
    ]


@router.post("/{organization_id}/members", response_model=dict, status_code=status.HTTP_201_CREATED)
async def add_member(
    organization_id: str,
    payload: MemberChange,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    try:
        role = OrganizationRole(payload.role.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Role must be admin, analyst, or viewer") from None
    if role == OrganizationRole.OWNER:
        raise HTTPException(status_code=400, detail="Use owner transfer to assign ownership")

    user = await db.get(User, payload.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=404, detail="Active user not found")
    existing = await db.scalar(select(OrganizationMembership.id).where(
        OrganizationMembership.organization_id == organization.id,
        OrganizationMembership.user_id == user.id,
    ))
    if existing:
        raise HTTPException(status_code=409, detail="User is already a member")
    membership = OrganizationMembership(organization_id=organization.id, user_id=user.id, role=role)
    db.add(membership)
    record_audit_event(
        db,
        action="organization.member_added",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user.id,
        details={"role": role.value},
        request=http_request,
    )
    now = datetime.now(timezone.utc)
    await queue_account_notification(
        db,
        user=user,
        kind="membership_added",
        context={
            "organization_name": organization.name,
            "role": role.value,
            "username": user.username,
            "message": f"You were added to {organization.name} as {role.value}.",
            "occurred_at": now.isoformat(timespec="seconds"),
        },
        idempotency_key=f"membership_added|{organization.id}|{user.id}|{now.isoformat(timespec='microseconds')}",
        organization_id=organization.id,
        severity="medium",
        in_app_body=f"You were added to {organization.name} as {role.value}.",
    )
    await notify_org_admins(
        db,
        organization_id=organization.id,
        kind="organization_notice",
        context={
            "organization_name": organization.name,
            "message": f"{current_user.username} added {user.username} as {role.value}.",
            "occurred_at": now.isoformat(timespec="seconds"),
        },
        idempotency_base=f"membership_added_admin|{organization.id}|{user.id}|{now.isoformat(timespec='microseconds')}",
        exclude_user_ids={current_user.id, user.id},
    )
    await db.commit()
    return {"user_id": user.id, "organization_id": organization.id, "role": role.value}


@router.patch("/{organization_id}/members/{user_id}", response_model=dict)
async def update_member_role(
    organization_id: str,
    user_id: str,
    payload: MemberRoleChange,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    try:
        role = OrganizationRole(payload.role.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid organization role") from None
    result = await db.execute(select(OrganizationMembership).where(
        OrganizationMembership.organization_id == organization.id,
        OrganizationMembership.user_id == user_id,
    ))
    membership = result.scalar_one_or_none()
    if membership is None:
        raise HTTPException(status_code=404, detail="Organization member not found")
    if membership.role == OrganizationRole.OWNER and role != OrganizationRole.OWNER:
        owners = await db.scalar(select(func.count(OrganizationMembership.id)).where(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.role == OrganizationRole.OWNER,
        ))
        if owners <= 1:
            raise HTTPException(status_code=409, detail="Transfer ownership before removing the last owner")
    if role == OrganizationRole.OWNER and membership.role != OrganizationRole.OWNER:
        raise HTTPException(status_code=400, detail="Owner transfer is not implemented yet")
    previous_role = membership.role
    membership.role = role
    now = datetime.now(timezone.utc)
    target_user = await db.get(User, user_id)
    if target_user is not None:
        await queue_account_notification(
            db,
            user=target_user,
            kind="role_changed",
            context={
                "organization_name": organization.name,
                "role": role.value,
                "previous_role": previous_role.value if hasattr(previous_role, "value") else str(previous_role),
                "username": target_user.username,
                "message": (
                    f"Your role in {organization.name} changed from "
                    f"{previous_role.value if hasattr(previous_role, 'value') else previous_role} to {role.value}."
                ),
                "occurred_at": now.isoformat(timespec="seconds"),
                "security_notice": "If you did not expect this change, contact an organization owner.",
            },
            idempotency_key=(
                f"org_role_changed|{organization.id}|{user_id}|"
                f"{previous_role.value if hasattr(previous_role, 'value') else previous_role}|{role.value}|{now.isoformat(timespec='microseconds')}"
            ),
            organization_id=organization.id,
            severity="high",
            in_app_body=f"Your role in {organization.name} changed to {role.value}.",
        )
        await notify_org_admins(
            db,
            organization_id=organization.id,
            kind="organization_notice",
            context={
                "organization_name": organization.name,
                "message": f"{current_user.username} changed {target_user.username}'s role to {role.value}.",
                "occurred_at": now.isoformat(timespec="seconds"),
            },
            idempotency_base=f"member_role_changed_admin|{organization.id}|{user_id}|{now.isoformat(timespec='microseconds')}",
            exclude_user_ids={current_user.id, user_id},
        )
    record_audit_event(
        db,
        action="organization.member_role_changed",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user_id,
        details={
            "previous_role": previous_role.value if hasattr(previous_role, "value") else str(previous_role),
            "new_role": role.value,
        },
        request=http_request,
    )
    await db.commit()
    return {"user_id": user_id, "organization_id": organization.id, "role": role.value}


@router.delete("/{organization_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    organization_id: str,
    user_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    if organization.id != organization_id:
        raise HTTPException(status_code=404, detail="Organization not found")
    result = await db.execute(select(OrganizationMembership).where(
        OrganizationMembership.organization_id == organization.id,
        OrganizationMembership.user_id == user_id,
    ))
    membership = result.scalar_one_or_none()
    if membership is None:
        raise HTTPException(status_code=404, detail="Organization member not found")
    if membership.role == OrganizationRole.OWNER:
        owners = await db.scalar(select(func.count(OrganizationMembership.id)).where(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.role == OrganizationRole.OWNER,
        ))
        if owners <= 1:
            raise HTTPException(status_code=409, detail="Transfer ownership before removing the last owner")
    previous_role = membership.role
    now = datetime.now(timezone.utc)
    target_user = await db.get(User, user_id)
    await db.delete(membership)
    if target_user is not None:
        await queue_email_to_address(
            db,
            to_email=target_user.email,
            kind="membership_removed",
            category="organization",
            context={
                "organization_name": organization.name,
                "role": previous_role.value if hasattr(previous_role, "value") else str(previous_role),
                "username": target_user.username,
                "message": f"You were removed from {organization.name}.",
                "occurred_at": now.isoformat(timespec="seconds"),
                "security_notice": "If you did not expect this change, contact an organization owner.",
            },
            idempotency_key=f"membership_removed|{organization.id}|{user_id}|{now.isoformat(timespec='microseconds')}",
            organization_id=organization.id,
            user_id=user_id,
        )
    await notify_org_admins(
        db,
        organization_id=organization.id,
        kind="organization_notice",
        context={
            "organization_name": organization.name,
            "message": f"{current_user.username} removed {target_user.username if target_user else user_id} from the organization.",
            "occurred_at": now.isoformat(timespec="seconds"),
        },
        idempotency_base=f"member_removed_admin|{organization.id}|{user_id}|{now.isoformat(timespec='microseconds')}",
        exclude_user_ids={current_user.id, user_id},
    )
    record_audit_event(
        db,
        action="organization.member_removed",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user_id,
        details={"previous_role": previous_role.value if hasattr(previous_role, "value") else str(previous_role)},
        request=http_request,
    )
    await db.commit()
