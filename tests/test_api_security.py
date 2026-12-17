"""
Security tests: ownership checks, scan target allowlist, report escaping,
secret key handling and password-change body.

Calls route coroutines directly with an in-memory SQLite session.
"""

import asyncio
from pathlib import Path

import pytest
from fastapi import BackgroundTasks, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from saf_py.database.models import Base, ScanType, ScanStatus
from saf_py.database.crud import UserCRUD, ScanCRUD
from saf_py.modules.reporting import ReportGenerator
from api.routes import alerts, auth, dashboard, scans, scheduled

ROOT = Path(__file__).parent.parent
AUTH_LOG = ROOT / 'data' / 'sample_logs' / 'auth.log'


def run(coro):
    return asyncio.run(coro)


def status_of(coro):
    with pytest.raises(HTTPException) as exc:
        run(coro)
    return exc.value.status_code


@pytest.fixture
def db():
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


@pytest.fixture
def alice(db):
    return UserCRUD.create(db, email='a@example.com', username='alice',
                           hashed_password=auth.get_password_hash('old-password'))


@pytest.fixture
def bob(db):
    return UserCRUD.create(db, email='b@example.com', username='bob', hashed_password='x')


def new_scan(db, user, scan_type, target, config=None):
    body = scans.ScanCreate(name='s', scan_type=scan_type, target=target, config=config)
    return run(scans.create_scan(body, BackgroundTasks(), current_user=user, db=db))


def new_schedule(db, user, target='127.0.0.1'):
    body = scheduled.ScheduledScanCreate(name='n', scan_type='port_scan', target=target,
                                         cron_expression='0 0 * * *')
    return run(scheduled.create_scheduled_scan(body, current_user=user, db=db))


# ---------- ownership ----------

def test_scheduled_scans_are_private(db, alice, bob):
    s = new_schedule(db, alice)

    assert run(scheduled.list_scheduled_scans(current_user=bob, db=db)) == []
    assert run(scheduled.list_scheduled_scans(active_only=True, current_user=bob, db=db)) == []
    assert len(run(scheduled.list_scheduled_scans(current_user=alice, db=db))) == 1

    upd = scheduled.ScheduledScanUpdate(name='hijack')
    assert status_of(scheduled.get_scheduled_scan(s.id, current_user=bob, db=db)) == 403
    assert status_of(scheduled.update_scheduled_scan(s.id, upd, current_user=bob, db=db)) == 403
    assert status_of(scheduled.toggle_scheduled_scan(s.id, current_user=bob, db=db)) == 403
    assert status_of(scheduled.delete_scheduled_scan(s.id, current_user=bob, db=db)) == 403
    # still there and unchanged for its owner
    assert run(scheduled.get_scheduled_scan(s.id, current_user=alice, db=db)).name == 'n'


def test_alerts_are_private(db, alice, bob):
    a = run(alerts.create_alert(alerts.AlertCreate(title='t', message='m', severity='high'),
                                current_user=alice, db=db))

    assert run(alerts.list_alerts(current_user=bob, db=db)) == []
    assert run(alerts.list_unacknowledged(current_user=bob, db=db)) == []
    assert run(alerts.get_alert_stats(current_user=bob, db=db)).total == 0
    assert run(dashboard.get_dashboard_stats(current_user=bob, db=db)).total_alerts == 0

    assert status_of(alerts.get_alert(a.id, current_user=bob, db=db)) == 403
    assert status_of(alerts.acknowledge_alert(a.id, current_user=bob, db=db)) == 403
    assert status_of(alerts.delete_alert(a.id, current_user=bob, db=db)) == 403

    assert run(alerts.get_alert_stats(current_user=alice, db=db)).total == 1
    assert run(alerts.acknowledge_alert(a.id, current_user=alice, db=db)).acknowledged


def test_cannot_cancel_someone_elses_scan(db, alice, bob):
    scan = ScanCRUD.create(db, name='s', scan_type=ScanType.PORT_SCAN,
                           target='127.0.0.1', user_id=alice.id)
    ScanCRUD.update_status(db, scan.id, ScanStatus.RUNNING)

    assert status_of(scans.cancel_scan(scan.id, current_user=bob, db=db)) == 403
    assert ScanCRUD.get_by_id(db, scan.id).status == ScanStatus.RUNNING


# ---------- target allowlist ----------

def test_log_scan_allows_sample_logs(db, alice):
    created = new_scan(db, alice, 'log_analysis', 'data/sample_logs/auth.log')
    assert Path(created.target) == AUTH_LOG.resolve()


@pytest.mark.parametrize('path', [
    str(ROOT / 'README.md'),
    'data/sample_logs/../saf_py.db',
    'data/saf_py.db',
    '.env',
])
def test_log_scan_rejects_paths_outside_allowlist(db, alice, path):
    assert status_of(scans.create_scan(
        scans.ScanCreate(name='s', scan_type='log_analysis', target=path),
        BackgroundTasks(), current_user=alice, db=db)) == 400


@pytest.mark.parametrize('target', ['127.0.0.1', '10.1.2.3', '192.168.1.1', 'localhost'])
def test_host_scan_allows_private_targets(db, alice, target):
    assert new_scan(db, alice, 'port_scan', target).target == target


@pytest.mark.parametrize('target', ['8.8.8.8', '1.1.1.1', '0.0.0.0', 'no-such-host.invalid'])
def test_host_scan_rejects_public_or_unresolvable_targets(db, alice, target):
    assert status_of(scans.create_scan(
        scans.ScanCreate(name='s', scan_type='vulnerability_scan', target=target),
        BackgroundTasks(), current_user=alice, db=db)) == 400


def test_full_scan_log_path_is_checked(db, alice):
    assert status_of(scans.create_scan(
        scans.ScanCreate(name='s', scan_type='full_scan', target='127.0.0.1',
                         config={'log_path': str(ROOT / 'README.md')}),
        BackgroundTasks(), current_user=alice, db=db)) == 400


def test_schedule_target_is_checked_on_create_and_update(db, alice):
    with pytest.raises(HTTPException) as exc:
        new_schedule(db, alice, target='8.8.8.8')
    assert exc.value.status_code == 400

    s = new_schedule(db, alice)
    upd = scheduled.ScheduledScanUpdate(target='8.8.8.8')
    assert status_of(scheduled.update_scheduled_scan(s.id, upd, current_user=alice, db=db)) == 400


# ---------- reports ----------

def test_html_report_escapes_untrusted_content(tmp_path):
    payload = '<script>alert(1)</script>'
    result = ReportGenerator({'formats': ['html']}).run(
        findings=[{'title': payload, 'description': 'd', 'severity': 'HIGH',
                   'evidence': '<img src=x onerror=alert(2)>'}],
        output_path=str(tmp_path / 'r'), title=payload)
    html = Path(result['generated_files'][0]).read_text(encoding='utf-8')
    assert payload not in html
    assert '<img src=x' not in html
    assert '&lt;script&gt;' in html


# ---------- auth ----------

@pytest.mark.parametrize('value', [None, '', '  ', 'your-super-secret-key-change-in-production'])
def test_secret_key_required(value):
    with pytest.raises(RuntimeError):
        auth.require_secret_key(value)


def test_secret_key_accepts_real_value():
    assert auth.require_secret_key('a-real-random-value') == 'a-real-random-value'


def test_change_password_uses_body(db, alice):
    bad = auth.PasswordChange(current_password='wrong', new_password='new-password-1')
    assert status_of(auth.change_password(bad, current_user=alice, db=db)) == 400

    ok = auth.PasswordChange(current_password='old-password', new_password='new-password-1')
    run(auth.change_password(ok, current_user=alice, db=db))
    assert auth.authenticate_user(db, 'alice', 'new-password-1')


def test_update_me_uses_body(db, alice):
    user = run(auth.update_me(auth.UserUpdate(full_name='Alice A'), current_user=alice, db=db))
    assert user.full_name == 'Alice A'


# ---------- report files belong to one scan ----------

def test_reports_from_an_earlier_scan_with_the_same_id_are_hidden(db, alice, tmp_path, monkeypatch):
    import os
    from api.routes import reports
    monkeypatch.setattr(reports, 'REPORTS_DIR', tmp_path)
    scan = ScanCRUD.create(db, name='s', scan_type=ScanType.LOG_ANALYSIS,
                           target=str(AUTH_LOG), user_id=alice.id)

    # left behind by a deleted scan / reset database that also had this id
    stale = tmp_path / f'scan_{scan.id}_20200101_000000.html'
    stale.write_text('<p>someone else</p>')
    old = scan.created_at.timestamp() - 86400 * 365
    os.utime(stale, (old, old))

    listed = run(reports.list_reports(scan.id, current_user=alice, db=db))['reports']
    assert listed == []
    assert status_of(reports.download_report(scan.id, 'html', current_user=alice, db=db)) == 404

    fresh = tmp_path / f'scan_{scan.id}_20990101_000000.html'
    fresh.write_text('<p>mine</p>')
    listed = run(reports.list_reports(scan.id, current_user=alice, db=db))['reports']
    assert [r['filename'] for r in listed] == [fresh.name]


@pytest.mark.parametrize('fmt', ['exe', '*', 'html/../x'])
def test_report_download_rejects_unknown_formats(db, alice, tmp_path, monkeypatch, fmt):
    from api.routes import reports
    monkeypatch.setattr(reports, 'REPORTS_DIR', tmp_path)
    scan = ScanCRUD.create(db, name='s', scan_type=ScanType.LOG_ANALYSIS,
                           target=str(AUTH_LOG), user_id=alice.id)
    assert status_of(reports.download_report(scan.id, fmt, current_user=alice, db=db)) == 400


def test_deleting_a_scan_deletes_its_reports(db, alice, tmp_path, monkeypatch):
    from api.routes import reports
    monkeypatch.setattr(reports, 'REPORTS_DIR', tmp_path)
    scan = ScanCRUD.create(db, name='s', scan_type=ScanType.LOG_ANALYSIS,
                           target=str(AUTH_LOG), user_id=alice.id)
    f = tmp_path / f'scan_{scan.id}_20990101_000000.csv'
    f.write_text('x')
    run(scans.delete_scan(scan.id, current_user=alice, db=db))
    assert not f.exists()
