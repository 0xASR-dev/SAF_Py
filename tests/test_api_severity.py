"""
API route tests for severity/status handling.

Calls the route coroutines directly with an in-memory SQLite session,
so no HTTP client dependency is needed.
"""

import asyncio
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from saf_py.database.models import Base, Severity, ScanType, ScanStatus
from saf_py.database.crud import UserCRUD, ScanCRUD, FindingCRUD
from api.routes import alerts, dashboard, scans

AUTH_LOG = Path(__file__).parent.parent / 'data' / 'sample_logs' / 'auth.log'


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def session_factory():
    engine = create_engine(
        'sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)


@pytest.fixture
def db(session_factory):
    session = session_factory()
    yield session
    session.close()


@pytest.fixture
def user(db):
    return UserCRUD.create(db, email='a@example.com', username='alice', hashed_password='x')


def make_scan(db, user, status=ScanStatus.COMPLETED):
    scan = ScanCRUD.create(db, name='s', scan_type=ScanType.LOG_ANALYSIS,
                           target=str(AUTH_LOG), user_id=user.id)
    ScanCRUD.update_status(db, scan.id, status)
    return scan


def test_execute_scan_stores_real_severity(db, session_factory, user):
    scan = ScanCRUD.create(db, name='logs', scan_type=ScanType.LOG_ANALYSIS,
                           target=str(AUTH_LOG), user_id=user.id)
    run(scans.execute_scan(scan.id, session_factory))

    db.expire_all()
    stored = {f.severity for f in FindingCRUD.get_by_scan(db, scan.id)}
    refreshed = ScanCRUD.get_by_id(db, scan.id)
    assert refreshed.status == ScanStatus.COMPLETED
    assert Severity.HIGH in stored
    # Summary counts must agree with stored rows
    high_rows = len(FindingCRUD.get_by_scan(db, scan.id, Severity.HIGH))
    assert refreshed.high_count == high_rows > 0


def test_dashboard_stats_and_distribution(db, user):
    scan = make_scan(db, user)
    FindingCRUD.create(db, scan_id=scan.id, title='c', description='', severity=Severity.CRITICAL)
    FindingCRUD.create(db, scan_id=scan.id, title='i', description='', severity=Severity.INFO)

    stats = run(dashboard.get_dashboard_stats(current_user=user, db=db))
    assert stats.critical_findings == 1
    assert stats.total_findings == 2

    dist = run(dashboard.get_severity_distribution(current_user=user, db=db))
    assert (dist.critical, dist.info, dist.high) == (1, 1, 0)


@pytest.mark.parametrize('value', ['high', 'HIGH', 'High'])
def test_create_alert_accepts_any_case(db, user, value):
    body = alerts.AlertCreate(title='t', message='m', severity=value)
    created = run(alerts.create_alert(body, current_user=user, db=db))
    assert created.severity == 'high'


def test_create_alert_rejects_unknown_severity(db, user):
    body = alerts.AlertCreate(title='t', message='m', severity='urgent')
    with pytest.raises(HTTPException) as exc:
        run(alerts.create_alert(body, current_user=user, db=db))
    assert exc.value.status_code == 400


def test_alert_stats_and_filter(db, user):
    for sev in ('critical', 'high', 'high'):
        run(alerts.create_alert(alerts.AlertCreate(title='t', message='m', severity=sev),
                                current_user=user, db=db))
    stats = run(alerts.get_alert_stats(current_user=user, db=db))
    assert (stats.total, stats.critical, stats.high) == (3, 1, 2)

    listed = run(alerts.list_alerts(severity='high', current_user=user, db=db))
    assert [a.severity for a in listed] == ['high', 'high']


def test_findings_severity_filter(db, user):
    scan = make_scan(db, user)
    FindingCRUD.create(db, scan_id=scan.id, title='c', description='', severity=Severity.CRITICAL)
    FindingCRUD.create(db, scan_id=scan.id, title='l', description='', severity=Severity.LOW)

    found = run(scans.get_scan_findings(scan.id, severity='critical', current_user=user, db=db))
    assert [f.title for f in found] == ['c']


def test_list_scans_status_filter(db, user):
    make_scan(db, user, ScanStatus.COMPLETED)
    make_scan(db, user, ScanStatus.FAILED)

    failed = run(scans.list_scans(status='failed', current_user=user, db=db))
    assert [s.status for s in failed] == ['failed']

    everything = run(scans.list_scans(current_user=user, db=db))
    assert len(everything) == 2
