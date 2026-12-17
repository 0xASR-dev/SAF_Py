"""
Password length rules and login rate limiting.
"""

import asyncio

import pytest
from fastapi import HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from saf_py.database.models import Base
from saf_py.database.crud import UserCRUD
from api.routes import auth


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def db():
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    UserCRUD.create(session, email='a@example.com', username='alice',
                    hashed_password=auth.get_password_hash('correct-password'))
    yield session
    session.close()


@pytest.fixture(autouse=True)
def fresh_limiter():
    auth.login_limiter.reset()
    yield
    auth.login_limiter.reset()


def request_from(ip):
    return Request({'type': 'http', 'client': (ip, 5555), 'headers': [], 'method': 'POST', 'path': '/'})


def login(db, password, ip='10.0.0.1', username='alice'):
    form = OAuth2PasswordRequestForm(username=username, password=password)
    return run(auth.login(request_from(ip), form_data=form, db=db))


def status_of(fn):
    with pytest.raises(HTTPException) as exc:
        fn()
    return exc.value


# ---------- password length ----------

@pytest.mark.parametrize('password', ['short', 'x' * 73, 'é' * 37])  # 'é'*37 = 74 bytes
def test_register_rejects_bad_password_length(password):
    with pytest.raises(ValidationError):
        auth.UserCreate(email='b@example.com', username='bob', password=password)


def test_register_accepts_72_bytes():
    assert auth.UserCreate(email='b@example.com', username='bob', password='y' * 72)


def test_change_password_rejects_over_72_bytes():
    with pytest.raises(ValidationError):
        auth.PasswordChange(current_password='x', new_password='z' * 73)


def test_full_password_is_hashed_not_char_sliced():
    # 72 two-byte characters are 144 bytes: hashing must not silently slice characters
    with pytest.raises(ValueError):
        auth.get_password_hash('é' * 72)


# ---------- rate limiting ----------

def test_successful_login_works(db):
    assert login(db, 'correct-password')['access_token']


def test_five_failures_then_locked_even_with_right_password(db):
    for _ in range(auth.LOGIN_MAX_FAILURES):
        assert status_of(lambda: login(db, 'wrong')).status_code == 401
    err = status_of(lambda: login(db, 'correct-password'))
    assert err.status_code == 429
    assert int(err.headers['Retry-After']) > 0


def test_lock_is_per_ip_and_username(db):
    for _ in range(auth.LOGIN_MAX_FAILURES):
        status_of(lambda: login(db, 'wrong', ip='10.0.0.1'))
    assert login(db, 'correct-password', ip='10.0.0.2')['access_token']  # other IP unaffected


def test_success_clears_failures(db):
    for _ in range(auth.LOGIN_MAX_FAILURES - 1):
        status_of(lambda: login(db, 'wrong'))
    login(db, 'correct-password')
    for _ in range(auth.LOGIN_MAX_FAILURES - 1):
        assert status_of(lambda: login(db, 'wrong')).status_code == 401


def test_failures_expire_after_window(db, monkeypatch):
    clock = {'t': 1000.0}
    monkeypatch.setattr(auth.time, 'monotonic', lambda: clock['t'])
    for _ in range(auth.LOGIN_MAX_FAILURES):
        status_of(lambda: login(db, 'wrong'))
    clock['t'] += auth.LOGIN_WINDOW_SECONDS + 1
    assert login(db, 'correct-password')['access_token']


# ---------- tokens (PyJWT) ----------

def test_login_token_round_trip(db):
    token = login(db, 'correct-password')['access_token']
    user = run(auth.get_current_user(token=token, db=db))
    assert user.username == 'alice'


@pytest.mark.parametrize('bad', ['not-a-token', 'forged'])
def test_bad_or_forged_tokens_are_rejected(db, bad):
    import jwt
    token = bad if bad == 'not-a-token' else jwt.encode({'sub': 'alice'}, 'an-attacker-key-that-is-long-enough-123', algorithm='HS256')
    assert status_of(lambda: run(auth.get_current_user(token=token, db=db))).status_code == 401


def test_expired_token_is_rejected(db):
    from datetime import timedelta
    token = auth.create_access_token({'sub': 'alice'}, expires_delta=timedelta(seconds=-1))
    assert status_of(lambda: run(auth.get_current_user(token=token, db=db))).status_code == 401
