"""
Authentication Routes for SAF-Py API
====================================

JWT-based authentication with login, register, and token refresh.
"""

import os
import threading
import time
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import jwt
from jwt import InvalidTokenError
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy.orm import Session

from saf_py.database.connection import get_db
from saf_py.database.crud import UserCRUD
from saf_py.database.models import User


router = APIRouter()

# Configuration
_EXAMPLE_SECRETS = {
    "",
    "your-secret-key-change-in-production",
    "your-super-secret-key-change-in-production",
}


def require_secret_key(value: Optional[str]) -> str:
    """Refuse to run with a missing or example JWT signing key."""
    if value is None or value.strip() in _EXAMPLE_SECRETS:
        raise RuntimeError(
            "SECRET_KEY is missing or still the example value. Set it in .env, e.g. "
            "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    return value


SECRET_KEY = require_secret_key(os.getenv("SECRET_KEY"))
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


# ============== Schemas ==============

class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int


class TokenData(BaseModel):
    username: Optional[str] = None
    user_id: Optional[int] = None


BCRYPT_MAX_BYTES = 72  # bcrypt ignores everything after 72 bytes


def check_password_length(value: str) -> str:
    """Passwords: at least 8 characters, at most 72 bytes (bcrypt's limit)."""
    if len(value) < 8:
        raise ValueError('Password must be at least 8 characters')
    if len(value.encode('utf-8')) > BCRYPT_MAX_BYTES:
        raise ValueError('Password must be at most 72 bytes (about 72 plain characters)')
    return value


class UserCreate(BaseModel):
    email: EmailStr
    username: str = Field(min_length=1, max_length=100)
    password: str
    full_name: Optional[str] = None

    _password_length = field_validator('password')(check_password_length)


class UserResponse(BaseModel):
    id: int
    email: str
    username: str
    full_name: Optional[str]
    is_active: bool
    is_admin: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class UserLogin(BaseModel):
    username: str
    password: str


class UserUpdate(BaseModel):
    full_name: Optional[str] = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str

    _password_length = field_validator('new_password')(check_password_length)


# ============== Helper Functions ==============

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """Hash a password. Longer than 72 bytes is refused: bcrypt would silently ignore the rest."""
    if len(password.encode('utf-8')) > BCRYPT_MAX_BYTES:
        raise ValueError('Password longer than 72 bytes')
    return pwd_context.hash(password)


# ============== Login rate limiting ==============

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60


class LoginLimiter:
    """Counts failed logins per (client IP, username) in a sliding window."""
    # ponytail: per-process memory; with several API workers use a shared store (e.g. Redis)

    def __init__(self):
        self._failures = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        recent = [t for t in self._failures.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def retry_after(self, key) -> int:
        """Seconds until this key may try again (0 = allowed now)."""
        with self._lock:
            now = time.monotonic()
            recent = self._recent(key, now)
            if len(recent) < LOGIN_MAX_FAILURES:
                return 0
            return int(recent[0] + LOGIN_WINDOW_SECONDS - now) + 1

    def record_failure(self, key) -> None:
        with self._lock:
            now = time.monotonic()
            self._failures[key] = self._recent(key, now) + [now]

    def clear(self, key) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_limiter = LoginLimiter()


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token."""
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def authenticate_user(db: Session, username: str, password: str) -> Optional[User]:
    """Authenticate a user by username/email and password."""
    # Try username first
    user = UserCRUD.get_by_username(db, username)
    if not user:
        # Try email
        user = UserCRUD.get_by_email(db, username)
    
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> User:
    """Get current authenticated user from JWT token."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: int = payload.get("user_id")
        
        if username is None:
            raise credentials_exception
        
        token_data = TokenData(username=username, user_id=user_id)
    except InvalidTokenError:
        raise credentials_exception
    
    user = UserCRUD.get_by_username(db, username=token_data.username)
    if user is None:
        raise credentials_exception
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled"
        )
    
    return user


# ============== Routes ==============

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """Register a new user."""
    # Check if user exists
    if UserCRUD.get_by_email(db, user_data.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    if UserCRUD.get_by_username(db, user_data.username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already taken"
        )
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user = UserCRUD.create(
        db,
        email=user_data.email,
        username=user_data.username,
        hashed_password=hashed_password,
        full_name=user_data.full_name
    )
    
    return user


@router.post("/login", response_model=Token)
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    """Login and get access token. Locks a client/username pair after repeated failures."""
    key = (request.client.host if request.client else 'unknown', form_data.username.lower())
    wait = login_limiter.retry_after(key)
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed logins. Try again in {wait // 60 + 1} minute(s).",
            headers={"Retry-After": str(wait)},
        )
    
    user = authenticate_user(db, form_data.username, form_data.password)
    
    if not user:
        login_limiter.record_failure(key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    login_limiter.clear(key)
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "user_id": user.id},
        expires_delta=access_token_expires
    )
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    """Get current user info."""
    return current_user


@router.put("/me", response_model=UserResponse)
async def update_me(
    update: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update current user info."""
    updates = {}
    if update.full_name is not None:
        updates['full_name'] = update.full_name
    
    if updates:
        user = UserCRUD.update(db, current_user.id, **updates)
        return user
    
    return current_user


@router.post("/change-password")
async def change_password(
    body: PasswordChange,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Change user password (sent in the JSON body, never the URL)."""
    if not verify_password(body.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect"
        )

    hashed_password = get_password_hash(body.new_password)
    UserCRUD.update(db, current_user.id, hashed_password=hashed_password)
    
    return {"message": "Password updated successfully"}
