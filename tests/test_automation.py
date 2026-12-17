"""
Automation tests: scans raise alerts, cancel is respected, scheduler
creates scans and stays in sync with the schedule routes.
"""

import asyncio
import inspect
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from saf_py.database.models import (
    Base, Scan, ScanType, ScanStatus, Severity, Alert, ScheduledScan
)
from saf_py.database.crud import UserCRUD, ScanCRUD, ScheduledScanCRUD
from saf_py.scheduler import scheduler
from saf_py.scheduler.scheduler import run_scheduled_scan
from api.routes import scans, scheduled

AUTH_LOG = str(Path(__file__).parent.parent / 'data' / 'sample_logs' / 'auth.log')


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def session_factory():
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False},
                           poolclass=StaticPool)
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


@pytest.fixture(autouse=True)
def clean_scheduler():
    yield
    for job in scheduler.get_jobs():
        scheduler.remove_job(job['id'])


def test_execute_scan_is_sync_so_it_runs_in_a_worker_thread():
    # async def would run blocking scans on the event loop and freeze the API
    assert not inspect.iscoroutinefunction(scans.execute_scan)


def test_high_findings_raise_one_alert_owned_by_scan_user(db, session_factory, user):
    scan = ScanCRUD.create(db, name='logs', scan_type=ScanType.LOG_ANALYSIS,
                           target=AUTH_LOG, user_id=user.id)
    scans.execute_scan(scan.id, session_factory)

    db.expire_all()
    alerts = db.query(Alert).all()
    assert len(alerts) == 1
    assert alerts[0].user_id == user.id
    assert alerts[0].scan_id == scan.id
    assert alerts[0].severity == Severity.HIGH
    assert 'logs' in alerts[0].title


def test_info_only_scan_raises_no_alert(db, session_factory, user, monkeypatch):
    monkeypatch.setattr(scans, 'run_log_analysis',
                        lambda target, config, cancel_check=None: [{'title': 'x', 'severity': 'INFO'}])
    scan = ScanCRUD.create(db, name='quiet', scan_type=ScanType.LOG_ANALYSIS,
                           target=AUTH_LOG, user_id=user.id)
    scans.execute_scan(scan.id, session_factory)
    assert db.query(Alert).count() == 0


def test_cancelled_scan_is_not_overwritten(db, session_factory, user, monkeypatch):
    scan = ScanCRUD.create(db, name='c', scan_type=ScanType.LOG_ANALYSIS,
                           target=AUTH_LOG, user_id=user.id)

    def cancel_midway(target, config, cancel_check=None):
        other = session_factory()
        ScanCRUD.update_status(other, scan.id, ScanStatus.CANCELLED)
        other.close()
        return [{'title': 'late', 'severity': 'HIGH'}]

    monkeypatch.setattr(scans, 'run_log_analysis', cancel_midway)
    scans.execute_scan(scan.id, session_factory)

    db.expire_all()
    assert ScanCRUD.get_by_id(db, scan.id).status == ScanStatus.CANCELLED
    assert db.query(Alert).count() == 0


def test_failed_scan_is_marked_failed(db, session_factory, user, monkeypatch):
    def boom(target, config, cancel_check=None):
        raise RuntimeError('scanner exploded')

    monkeypatch.setattr(scans, 'run_log_analysis', boom)
    scan = ScanCRUD.create(db, name='f', scan_type=ScanType.LOG_ANALYSIS,
                           target=AUTH_LOG, user_id=user.id)
    scans.execute_scan(scan.id, session_factory)
    db.expire_all()
    assert ScanCRUD.get_by_id(db, scan.id).status == ScanStatus.FAILED


def test_run_scheduled_scan_creates_linked_scan_and_counts_run(db, session_factory, user):
    sched = ScheduledScanCRUD.create(db, name='nightly', scan_type=ScanType.LOG_ANALYSIS,
                                     target=AUTH_LOG, cron_expression='0 0 * * *',
                                     user_id=user.id)
    run(run_scheduled_scan(sched.id, session_factory))

    db.expire_all()
    created = db.query(Scan).all()
    assert len(created) == 1
    assert created[0].scheduled_scan_id == sched.id
    assert created[0].status == ScanStatus.COMPLETED
    assert ScheduledScanCRUD.get_by_id(db, sched.id).run_count == 1


def body(cron='0 0 * * *', target=AUTH_LOG):
    return scheduled.ScheduledScanCreate(name='n', scan_type='log_analysis', target=target,
                                         cron_expression=cron)


def test_schedule_routes_keep_scheduler_in_sync(db, user):
    created = run(scheduled.create_scheduled_scan(body(), current_user=user, db=db))
    job_id = f'scheduled_{created.id}'
    assert scheduler.has_job(job_id)

    run(scheduled.toggle_scheduled_scan(created.id, current_user=user, db=db))  # now inactive
    assert not scheduler.has_job(job_id)

    run(scheduled.toggle_scheduled_scan(created.id, current_user=user, db=db))  # active again
    assert scheduler.has_job(job_id)

    run(scheduled.update_scheduled_scan(
        created.id, scheduled.ScheduledScanUpdate(is_active=False), current_user=user, db=db))
    assert not scheduler.has_job(job_id)

    run(scheduled.update_scheduled_scan(
        created.id, scheduled.ScheduledScanUpdate(is_active=True), current_user=user, db=db))
    run(scheduled.delete_scheduled_scan(created.id, current_user=user, db=db))
    assert not scheduler.has_job(job_id)


@pytest.mark.parametrize('cron', ['99 * * * *', 'a b c d e', '* * * *'])
def test_invalid_cron_is_rejected(db, user, cron):
    with pytest.raises(HTTPException) as exc:
        run(scheduled.create_scheduled_scan(body(cron), current_user=user, db=db))
    assert exc.value.status_code == 400
    assert db.query(ScheduledScan).count() == 0


def test_invalid_cron_on_update_is_rejected(db, user):
    created = run(scheduled.create_scheduled_scan(body(), current_user=user, db=db))
    with pytest.raises(HTTPException) as exc:
        run(scheduled.update_scheduled_scan(
            created.id, scheduled.ScheduledScanUpdate(cron_expression='99 * * * *'),
            current_user=user, db=db))
    assert exc.value.status_code == 400


def test_next_run_is_stored_as_naive_utc(db, session_factory, user):
    sched = ScheduledScanCRUD.create(db, name='n', scan_type=ScanType.LOG_ANALYSIS,
                                     target=AUTH_LOG, cron_expression='0 0 * * *',
                                     user_id=user.id)
    from datetime import datetime, timezone
    scheduler.add_scan_job(f'scheduled_{sched.id}', '0 0 * * *', run_scheduled_scan,
                           {'scheduled_scan_id': sched.id, 'db_session_factory': session_factory})
    job = scheduler._scheduler.get_job(f'scheduled_{sched.id}')
    # pretend the scheduler is running so the job has a next_run_time
    job.next_run_time = datetime(2030, 1, 1, 5, 30, tzinfo=timezone.utc).astimezone()
    run(run_scheduled_scan(sched.id, session_factory))
    db.expire_all()
    assert ScheduledScanCRUD.get_by_id(db, sched.id).next_run_at == datetime(2030, 1, 1, 5, 30)


def test_scan_failing_while_saving_keeps_no_partial_findings(db, session_factory, user, monkeypatch):
    from saf_py.database.crud import FindingCRUD
    from saf_py.database.models import Finding
    real_create, calls = FindingCRUD.create, []

    def flaky_create(*args, **kwargs):
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError('disk full')
        return real_create(*args, **kwargs)

    monkeypatch.setattr(scans.FindingCRUD, 'create', staticmethod(flaky_create))
    scan = ScanCRUD.create(db, name='flaky', scan_type=ScanType.LOG_ANALYSIS,
                           target=AUTH_LOG, user_id=user.id)
    scans.execute_scan(scan.id, session_factory)

    db.expire_all()
    failed = ScanCRUD.get_by_id(db, scan.id)
    assert failed.status == ScanStatus.FAILED
    assert db.query(Finding).filter(Finding.scan_id == scan.id).count() == 0
    assert (failed.total_findings, failed.high_count, failed.risk_score) == (0, 0, 0.0)
    assert db.query(Alert).count() == 0


def test_cancel_stops_a_running_port_scan(db, session_factory, user, monkeypatch):
    import time as _time
    from saf_py.modules.scanner.port_scanner import PortScanner
    scan = ScanCRUD.create(db, name='long', scan_type=ScanType.PORT_SCAN, target='127.0.0.1',
                           user_id=user.id, config={'ports': '1-40'})
    checked = []

    def slow_check(self, target, port, timeout):
        checked.append(port)
        if len(checked) == 2:  # user presses Cancel while the scan runs
            other = session_factory()
            ScanCRUD.update_status(other, scan.id, ScanStatus.CANCELLED)
            other.close()
        _time.sleep(0.05)
        return False, None

    monkeypatch.setattr(PortScanner, '_check_port', slow_check)
    monkeypatch.setattr(PortScanner, '__init__', lambda self, config=None, cancel_check=None: (
        PortScanner.__bases__[0].__init__(self, 'port_scanner', config),
        setattr(self, 'default_ports', '1-40'), setattr(self, 'timeout', 1),
        setattr(self, 'max_threads', 1), setattr(self, 'cancel_check', cancel_check))[0])

    scans.execute_scan(scan.id, session_factory)

    db.expire_all()
    assert ScanCRUD.get_by_id(db, scan.id).status == ScanStatus.CANCELLED
    assert len(checked) < 40  # stopped early instead of scanning every port
