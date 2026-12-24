from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user, require_roles
from app.database import get_db
from app.models.entities import User
from app.security.authentication import create_access_token, hash_password, verify_password
from app.security.authorization import VALID_ROLES
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Authentication & Users"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(default="VIEWER")


@router.post("/auth/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username.strip(), User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")
    token = create_access_token(user.username, user.role)
    write_audit_log(db, actor=user.username, event_type="USER_LOGIN", target_resource=user.username)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"username": user.username, "email": user.email, "role": user.role},
    }


@router.post("/auth/logout")
def logout(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    write_audit_log(db, actor=user.username, event_type="USER_LOGOUT", target_resource=user.username)
    return {"message": "Logged out successfully. Discard client JWT token."}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "email": user.email, "role": user.role, "is_active": user.is_active}


@router.get("/users")
def list_users(
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    rows = db.query(User).order_by(User.id.asc()).all()
    return [
        {
            "id": r.id,
            "username": r.username,
            "email": r.email,
            "role": r.role,
            "is_active": r.is_active,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    role = payload.role.upper()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Invalid role. Must be one of {sorted(VALID_ROLES)}.")
    if db.query(User).filter((User.username == payload.username.strip()) | (User.email == payload.email.strip())).first():
        raise HTTPException(status_code=409, detail="Username or email already exists.")
    new_user = User(
        username=payload.username.strip(),
        email=payload.email.strip(),
        password_hash=hash_password(payload.password),
        role=role,
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    write_audit_log(db, actor=admin.username, event_type="USER_CREATED", target_resource=new_user.username, details={"role": role})
    return {"id": new_user.id, "username": new_user.username, "email": new_user.email, "role": new_user.role}
