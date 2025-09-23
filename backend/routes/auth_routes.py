# backend/routes/auth_routes.py
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from database.db import get_db
from database import models
from auth.auth import (
    verify_password,
    get_password_hash,
    create_access_token,
    get_current_user,
)
from config.settings import settings

logger = logging.getLogger(__name__)

# app.py-তে include হবে: app.include_router(auth_router, prefix="/api")
auth_router = APIRouter(prefix="/auth", tags=["auth"])

# ---------- Schemas ----------
class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)

class MessageOut(BaseModel):
    message: str

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"

class LoginIn(BaseModel):
    email: Optional[EmailStr] = None
    username: Optional[str] = Field(default=None, min_length=3, max_length=50)
    password: str = Field(min_length=6, max_length=128)

# ---------- Helpers ----------
def _get_user_by_identity(
    db: Session, *, email: Optional[str], username: Optional[str]
) -> Optional[models.User]:
    q = db.query(models.User)
    if email:
        return q.filter(models.User.email == email).first()
    if username:
        return q.filter(models.User.username == username).first()
    return None

def _token_expiry_minutes() -> int:
    try:
        return int(getattr(settings, "ACCESS_TOKEN_EXPIRE_MINUTES", 60) or 60)
    except Exception:
        return 60

# ---------- Routes ----------
@auth_router.post("/register", response_model=MessageOut, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    # unique check
    existing = (
        db.query(models.User)
        .filter(
            (models.User.username == payload.username) | (models.User.email == payload.email)
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")

    try:
        user = models.User(
            username=payload.username,
            email=payload.email,
            password_hash=get_password_hash(payload.password),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return MessageOut(message="User created successfully")
    except Exception:
        logger.exception("Error during user registration")
        db.rollback()
        raise HTTPException(status_code=500, detail="Internal server error")

@auth_router.post("/login", response_model=TokenOut)
def login(response: Response, payload: LoginIn, db: Session = Depends(get_db)):
    if not payload.email and not payload.username:
        raise HTTPException(status_code=422, detail="Email or username is required")

    user = _get_user_by_identity(db, email=payload.email, username=payload.username)
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    expires_delta = timedelta(minutes=_token_expiry_minutes())
    token = create_access_token(data={"sub": user.username}, expires_delta=expires_delta)

    # HttpOnly cookie (frontend withCredentials=true হলে)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        max_age=int(expires_delta.total_seconds()),
        samesite="lax",
        secure=False,  # প্রোডে True + HTTPS
        path="/",
    )
    return TokenOut(access_token=token)

@auth_router.get("/me")
def read_current_user(current_user: models.User = Depends(get_current_user)):
    return {"id": current_user.id, "username": current_user.username, "email": current_user.email}
