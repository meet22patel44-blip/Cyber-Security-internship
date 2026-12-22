"""Authentication, profile, session management, and RBAC user management endpoints."""

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rate_limit import limiter
from app.models.user import Role, User, UserSession
from app.schemas.auth import (
    AdminUserUpdateRequest,
    AuthTokenResponse,
    PasswordChangeRequest,
    SessionOut,
    UserLoginRequest,
    UserOut,
    UserProfileUpdate,
    UserRegisterRequest,
)
from app.security.jwt_auth import (
    create_access_token,
    get_current_auth_context,
    get_current_user,
    require_admin,
)
from app.security.password import hash_password, verify_password
from app.services.audit_service import record_audit_log


router = APIRouter(prefix="/auth", tags=["Authentication & Users"])


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("10/minute")
def register_user(
    request: Request,
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
):
    """Register a new security analyst account and issue an authenticated session."""
    existing = (
        db.query(User)
        .filter(or_(User.email == payload.email.lower(), User.username == payload.username))
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or username already exists.",
        )

    analyst_role = db.query(Role).filter(Role.name == "analyst").first()
    if analyst_role is None:
        analyst_role = Role(
            name="analyst",
            description="Security Analyst",
            permissions_json=["targets:write", "scans:run", "vulns:triage", "reports:generate"],
        )
        db.add(analyst_role)
        db.flush()

    user = User(
        email=payload.email.lower(),
        username=payload.username,
        full_name=payload.full_name.strip() or payload.username,
        password_hash=hash_password(payload.password),
        role_id=analyst_role.id,
        is_active=True,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, jti, expires_at = create_access_token(user)
    session = UserSession(
        user_id=user.id,
        token_jti=jti,
        user_agent=(request.headers.get("user-agent") or "")[:512],
        ip_address=_client_ip(request),
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()

    record_audit_log(
        db,
        action="USER_REGISTERED",
        user=user,
        resource_type="user",
        resource_id=str(user.id),
        details={"role": analyst_role.name},
        ip_address=_client_ip(request),
    )

    return AuthTokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.post("/login", response_model=AuthTokenResponse)
@limiter.limit("15/minute")
def login(
    request: Request,
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
):
    """Authenticate by username or email and return a signed JWT session."""
    ident = payload.identifier.strip()
    user = (
        db.query(User)
        .filter(or_(User.username == ident, User.email == ident.lower()))
        .first()
    )
    ip = _client_ip(request)
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            action="USER_LOGIN_FAILED",
            username_override=ident[:100],
            resource_type="auth",
            details={"reason": "invalid_credentials"},
            ip_address=ip,
            status="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    if not user.is_active:
        record_audit_log(
            db,
            action="USER_LOGIN_FAILED",
            user=user,
            resource_type="auth",
            details={"reason": "account_disabled"},
            ip_address=ip,
            status="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact an administrator.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    token, jti, expires_at = create_access_token(user)
    session = UserSession(
        user_id=user.id,
        token_jti=jti,
        user_agent=(request.headers.get("user-agent") or "")[:512],
        ip_address=ip,
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()
    db.refresh(user)

    record_audit_log(
        db,
        action="USER_LOGIN",
        user=user,
        resource_type="session",
        resource_id=str(session.id),
        ip_address=ip,
    )

    return AuthTokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.post("/logout")
def logout(
    request: Request,
    auth_ctx=Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    """Revoke the current active JWT session."""
    user, session = auth_ctx
    session.is_revoked = True
    db.commit()

    record_audit_log(
        db,
        action="USER_LOGOUT",
        user=user,
        resource_type="session",
        resource_id=str(session.id),
        ip_address=_client_ip(request),
    )
    return {"message": "Session revoked successfully."}


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    """Return the authenticated user's profile and role."""
    return UserOut.model_validate(current_user)


@router.patch("/profile", response_model=UserOut)
def update_profile(
    request: Request,
    payload: UserProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update authenticated user's full name or email."""
    if payload.email and payload.email.lower() != current_user.email:
        conflict = (
            db.query(User)
            .filter(User.email == payload.email.lower(), User.id != current_user.id)
            .first()
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Email is already in use.")
        current_user.email = payload.email.lower()

    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip()

    db.commit()
    db.refresh(current_user)

    record_audit_log(
        db,
        action="PROFILE_UPDATED",
        user=current_user,
        resource_type="user",
        resource_id=str(current_user.id),
        ip_address=_client_ip(request),
    )
    return UserOut.model_validate(current_user)


@router.post("/change-password")
def change_password(
    request: Request,
    payload: PasswordChangeRequest,
    auth_ctx=Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    """Change user password and revoke all other active sessions."""
    user, current_session = auth_ctx
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    user.password_hash = hash_password(payload.new_password)
    (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id, UserSession.id != current_session.id)
        .update({"is_revoked": True})
    )
    db.commit()

    record_audit_log(
        db,
        action="PASSWORD_CHANGED",
        user=user,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=_client_ip(request),
    )
    return {"message": "Password updated and other active sessions revoked."}


@router.get("/sessions", response_model=List[SessionOut])
def list_my_sessions(
    auth_ctx=Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    """List recent login sessions for the authenticated user."""
    user, current_session = auth_ctx
    sessions = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )
    result: List[SessionOut] = []
    for sess in sessions:
        out = SessionOut.model_validate(sess)
        out.is_current = sess.id == current_session.id
        result.append(out)
    return result


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: int,
    request: Request,
    auth_ctx=Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    """Revoke a specific session belonging to the current user."""
    user, _ = auth_ctx
    target_session = (
        db.query(UserSession)
        .filter(UserSession.id == session_id, UserSession.user_id == user.id)
        .first()
    )
    if target_session is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    target_session.is_revoked = True
    db.commit()

    record_audit_log(
        db,
        action="SESSION_REVOKED",
        user=user,
        resource_type="session",
        resource_id=str(session_id),
        ip_address=_client_ip(request),
    )
    return {"message": "Session revoked."}


@router.get("/users", response_model=List[UserOut])
def admin_list_users(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Admin-only: list all registered platform users."""
    users = db.query(User).order_by(User.created_at.asc()).all()
    return [UserOut.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=UserOut)
def admin_update_user(
    user_id: int,
    request: Request,
    payload: AdminUserUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Admin-only: update a user's role or active status."""
    target_user = db.query(User).filter(User.id == user_id).first()
    if target_user is None:
        raise HTTPException(status_code=404, detail="User not found.")

    if target_user.id == admin_user.id and payload.is_active is False:
        raise HTTPException(status_code=400, detail="Administrators cannot deactivate their own account.")

    if payload.role_name is not None:
        role = db.query(Role).filter(Role.name == payload.role_name).first()
        if role is None:
            raise HTTPException(status_code=404, detail="Role not found.")
        target_user.role_id = role.id

    if payload.is_active is not None:
        target_user.is_active = payload.is_active
        if not payload.is_active:
            db.query(UserSession).filter(UserSession.user_id == target_user.id).update(
                {"is_revoked": True}
            )

    db.commit()
    db.refresh(target_user)

    record_audit_log(
        db,
        action="USER_ADMIN_UPDATED",
        user=admin_user,
        resource_type="user",
        resource_id=str(target_user.id),
        details={"role_name": payload.role_name, "is_active": payload.is_active},
        ip_address=_client_ip(request),
    )
    return UserOut.model_validate(target_user)
