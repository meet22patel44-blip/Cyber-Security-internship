"""Pydantic schemas for authentication, users, roles, and sessions."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RoleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    permissions_json: List[str]


class UserRegisterRequest(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    full_name: str = Field(default="", max_length=150)
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=255, description="Username or email")
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    username: str
    full_name: str
    is_active: bool
    role: RoleOut
    last_login_at: Optional[datetime] = None
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserOut


class UserProfileUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, max_length=150)
    email: Optional[EmailStr] = None


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    token_jti: str
    user_agent: str
    ip_address: str
    is_revoked: bool
    expires_at: datetime
    created_at: datetime
    is_current: bool = False


class AdminUserUpdateRequest(BaseModel):
    role_name: Optional[str] = Field(default=None, pattern=r"^(admin|analyst)$")
    is_active: Optional[bool] = None
