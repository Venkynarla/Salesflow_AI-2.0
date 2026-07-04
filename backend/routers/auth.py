"""Auth API routes — lightweight multi-user support with admin controls."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.models.database import get_db
from backend.models.db import User
from backend.services.auth import (
    create_session,
    get_user_from_token,
    hash_password,
    is_admin,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])


class RegisterIn(BaseModel):
    name: str
    email: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


class RoleIn(BaseModel):
    role: str  # "admin" | "member"


class ActiveIn(BaseModel):
    is_active: bool


class UserOut(BaseModel):
    id: int
    name: str
    email: str
    role: str
    is_active: bool

    class Config:
        from_attributes = True


class AuthOut(BaseModel):
    token: str
    user: UserOut


def current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> Optional[User]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return get_user_from_token(db, authorization.split(" ", 1)[1].strip())


def require_user(user: Optional[User] = Depends(current_user)) -> User:
    if not user:
        raise HTTPException(401, "Sign in required")
    if not user.is_active:
        raise HTTPException(403, "Your account has been restricted. Contact an admin.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not is_admin(user):
        raise HTTPException(403, "Admin access required")
    return user


@router.post("/register", response_model=AuthOut)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(400, "Valid email is required")
    if len(payload.password) < 4:
        raise HTTPException(400, "Password must be at least 4 characters")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "An account with this email already exists")
    is_first_user = db.query(User).count() == 0
    user = User(
        name=payload.name.strip() or email.split("@")[0],
        email=email,
        password_hash=hash_password(payload.password),
        role="admin" if is_first_user else "member",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_session(db, user.id)
    return {"token": token, "user": user}


@router.post("/login", response_model=AuthOut)
def login(payload: LoginIn, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    if not user.is_active:
        raise HTTPException(403, "Your account has been restricted. Contact an admin.")
    token = create_session(db, user.id)
    return {"token": token, "user": user}


@router.get("/me", response_model=Optional[UserOut])
def me(user: Optional[User] = Depends(current_user)):
    return user


# ── Admin-only user management ──────────────────────────────────────────────

@router.get("/users", response_model=List[UserOut])
def list_users(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    return db.query(User).order_by(User.name).all()


@router.post("/users/{user_id}/role", response_model=UserOut)
def set_user_role(user_id: int, payload: RoleIn, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    if payload.role not in ("admin", "member"):
        raise HTTPException(400, "role must be 'admin' or 'member'")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == admin.id and payload.role != "admin":
        admins_left = db.query(User).filter(User.role == "admin", User.id != admin.id).count()
        if admins_left == 0:
            raise HTTPException(400, "You are the only admin — promote someone else first")
    target.role = payload.role
    db.commit()
    db.refresh(target)
    return target


@router.post("/users/{user_id}/active", response_model=UserOut)
def set_user_active(user_id: int, payload: ActiveIn, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == admin.id and not payload.is_active:
        raise HTTPException(400, "You can't restrict your own account")
    target.is_active = payload.is_active
    db.commit()
    db.refresh(target)
    return target


@router.delete("/users/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    from backend.models.db import Contact, Campaign
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == admin.id:
        raise HTTPException(400, "You can't delete your own account while logged in as it")
    db.query(Contact).filter(Contact.owner_id == user_id).update({"owner_id": None})
    db.query(Campaign).filter(Campaign.owner_id == user_id).update({"owner_id": None})
    db.delete(target)
    db.commit()
    return {"message": "User deleted. Their campaigns/contacts remain but become unowned."}


@router.get("/activity")
def admin_activity_feed(limit: int = 200, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Admin-only: a live feed of what every user has been doing — contact
    creation, enrichment, drafts, sends, step completions, etc. — across the
    whole platform, plus a per-user action-count summary."""
    from backend.models.db import Activity, Contact

    rows = (
        db.query(Activity, Contact)
        .join(Contact, Activity.contact_id == Contact.id)
        .order_by(Activity.created_at.desc())
        .limit(limit)
        .all()
    )
    users_by_id = {u.id: u for u in db.query(User).all()}

    feed = []
    per_user_counts: dict = {}
    for activity, contact in rows:
        owner = users_by_id.get(contact.owner_id)
        owner_label = owner.name if owner else "Guest / unassigned"
        per_user_counts[owner_label] = per_user_counts.get(owner_label, 0) + 1
        feed.append({
            "id": activity.id,
            "activity_type": activity.activity_type,
            "detail": activity.detail,
            "created_at": activity.created_at.isoformat() if activity.created_at else None,
            "contact_id": contact.id,
            "contact_name": contact.name,
            "user": owner_label,
        })

    return {"feed": feed, "per_user_counts": per_user_counts}
