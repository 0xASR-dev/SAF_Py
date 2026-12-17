"""
Vulnerability scan enrichment: banner fingerprinting, NVD CVE lookup
(network mocked), SSL/TLS checks against a local TLS server, and storage.
"""

import datetime as dt
import ipaddress
import socket
import ssl
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from saf_py.modules.scanner import enrichment
from saf_py.modules.scanner.cve_lookup import CVELookup
from saf_py.modules.scanner.ssl_analyzer import SSLAnalyzer
from saf_py.database.models import Base, ScanType, Severity, Finding
from saf_py.database.crud import UserCRUD, ScanCRUD
from api.routes import scans


# ---------- banner -> product/version ----------

@pytest.mark.parametrize('banner, service, name, version', [
    ('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6', 'SSH', 'OpenSSH', '8.9'),
    ('HTTP/1.1 400 Bad Request\r\nServer: Apache/2.4.49 (Unix)\r\n', 'HTTP', 'Apache HTTP Server', '2.4.49'),
    ('HTTP/1.1 400 Bad Request\r\nServer: nginx/1.18.0\r\n', 'HTTP-Proxy', 'nginx', '1.18.0'),
    ('220 (vsFTPd 2.3.4)', 'FTP', 'vsftpd', '2.3.4'),
    ('J\x00\x00\x00\n5.5.5-10.3.39-MariaDB-0ubuntu0.20.04.2\x00', 'MySQL', 'MariaDB', '10.3.39'),
    ('J\x00\x00\x00\n8.0.33\x00', 'MySQL', 'MySQL', '8.0.33'),
])
def test_identify_product(banner, service, name, version):
    product = enrichment.identify_product(banner, service)
    assert (product['name'], product['version']) == (name, version)
    assert product['cpes'] and all(c.startswith('cpe:2.3:a:') for c in product['cpes'])


@pytest.mark.parametrize('banner', [None, '', 'hello', 'Server: nginx'])
def test_identify_product_unknown(banner):
    assert enrichment.identify_product(banner, 'HTTP') is None


def test_mysql_rule_needs_mysql_service():
    # a bare version string on a random port must not be called MySQL
    assert enrichment.identify_product('8.0.33', 'unknown') is None


# ---------- NVD client ----------

RANGED = {'criteria': 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*', 'vulnerable': True,
          'versionStartIncluding': '8.5', 'versionEndExcluding': '9.8'}
UNBOUNDED = {'criteria': 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*', 'vulnerable': True}
EXACT = {'criteria': 'cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*', 'vulnerable': True}
OTHER_PRODUCT = {'criteria': 'cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*', 'vulnerable': True,
                 'versionEndExcluding': '12'}


def nvd_item(cve_id, score=None, severity=None, desc='desc', matches=(RANGED,)):
    metrics = {}
    if score is not None:
        metrics['cvssMetricV31'] = [{'cvssData': {'baseScore': score, 'baseSeverity': severity}}]
    return {'cve': {'id': cve_id, 'descriptions': [{'lang': 'en', 'value': desc}],
                    'metrics': metrics, 'references': [{'url': f'https://nvd.nist.gov/vuln/detail/{cve_id}'}],
                    'configurations': [{'nodes': [{'cpeMatch': list(matches)}]}]}}


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    def json(self):
        return self._data


def test_search_by_cpe_uses_virtual_match_and_caches(monkeypatch):
    calls = []

    def fake_get(url, params, headers, timeout):
        calls.append(params)
        return FakeResponse(200, {'vulnerabilities': [nvd_item('CVE-2023-0001', 7.5, 'HIGH')]})

    monkeypatch.setattr('saf_py.modules.scanner.cve_lookup.requests.get', fake_get)
    lookup = CVELookup(min_interval=0)
    first = lookup.search_by_cpe('cpe:2.3:a:openbsd:openssh:8.9')
    second = lookup.search_by_cpe('cpe:2.3:a:openbsd:openssh:8.9')

    assert first == second and first[0]['cve_id'] == 'CVE-2023-0001'
    assert len(calls) == 1  # cached
    assert calls[0]['virtualMatchString'] == 'cpe:2.3:a:openbsd:openssh:8.9'
    assert 'noRejected' in calls[0]


def test_search_by_cpe_drops_unbounded_all_versions_matches(monkeypatch):
    items = [nvd_item('CVE-RANGE', 8.1, 'HIGH', matches=[RANGED]),
             nvd_item('CVE-1999-OLD', 10.0, 'CRITICAL', matches=[UNBOUNDED]),
             nvd_item('CVE-EXACT', 5.3, 'MEDIUM', matches=[EXACT]),
             nvd_item('CVE-OS-ONLY', 7.0, 'HIGH', matches=[UNBOUNDED, OTHER_PRODUCT])]
    monkeypatch.setattr('saf_py.modules.scanner.cve_lookup.requests.get',
                        lambda *a, **k: FakeResponse(200, {'vulnerabilities': items}))
    found = CVELookup(min_interval=0).search_by_cpe('cpe:2.3:a:openbsd:openssh:8.9')
    assert [c['cve_id'] for c in found] == ['CVE-RANGE', 'CVE-EXACT']


def test_search_by_cpe_returns_none_when_unavailable(monkeypatch):
    monkeypatch.setattr('saf_py.modules.scanner.cve_lookup.requests.get',
                        lambda *a, **k: FakeResponse(403))
    assert CVELookup(min_interval=0).search_by_cpe('cpe:2.3:a:x:y:1') is None


# ---------- enrichment ----------

class FakeLookup:
    def __init__(self, results):
        self.results, self.queries = results, []

    def search_by_cpe(self, cpe, limit=50):
        self.queries.append(cpe)
        return self.results


OPEN_SSH = [{'port': 22, 'service': 'SSH', 'banner': 'SSH-2.0-OpenSSH_8.9p1'}]


def test_enrich_creates_cve_findings_sorted_and_capped():
    lookup = FakeLookup([
        {'cve_id': 'CVE-1', 'description': 'low', 'cvss_v3': 3.1, 'cvss_v2': None, 'severity': 'LOW',
         'published': '', 'cwes': [], 'references': ['https://a']},
        {'cve_id': 'CVE-2', 'description': 'crit', 'cvss_v3': 9.8, 'cvss_v2': None, 'severity': 'CRITICAL',
         'published': '', 'cwes': ['CWE-78'], 'references': ['https://b']},
        {'cve_id': 'CVE-3', 'description': 'high', 'cvss_v3': 7.5, 'cvss_v2': None, 'severity': 'HIGH',
         'published': '', 'cwes': [], 'references': []},
    ])
    findings = enrichment.enrich_open_ports('10.0.0.5', OPEN_SSH, cve_lookup=lookup,
                                            max_cves=2, fingerprint=False, check_tls=False)

    cves = [f for f in findings if f['category'] == 'cve']
    assert [f['cve_id'] for f in cves] == ['CVE-2', 'CVE-3']
    assert [f['severity'] for f in cves] == ['CRITICAL', 'HIGH']
    top = cves[0]
    assert (top['cvss_score'], top['port'], top['service'], top['target']) == (9.8, 22, 'SSH', '10.0.0.5')
    assert 'OpenSSH 8.9' in top['title']
    assert 'backport' in top['description'].lower()
    assert lookup.queries == ['cpe:2.3:a:openbsd:openssh:8.9']

    detected = [f for f in findings if f['category'] == 'service_version']
    assert detected and detected[0]['severity'] == 'INFO'
    summary = [f for f in findings if f['category'] == 'cve_summary']
    assert summary and '3' in summary[0]['description']  # total matched, not just shown


def test_enrich_reports_lookup_failure():
    findings = enrichment.enrich_open_ports('10.0.0.5', OPEN_SSH, cve_lookup=FakeLookup(None),
                                            fingerprint=False, check_tls=False)
    assert any(f['title'].startswith('CVE lookup unavailable') for f in findings)
    assert not any(f['category'] == 'cve' for f in findings)


def test_enrich_skips_cve_lookup_when_disabled():
    lookup = FakeLookup([])
    enrichment.enrich_open_ports('10.0.0.5', OPEN_SSH, cve_lookup=lookup, cve_enabled=False,
                                 fingerprint=False, check_tls=False)
    assert lookup.queries == []


def test_enrich_unscored_cve_is_medium():
    lookup = FakeLookup([{'cve_id': 'CVE-9', 'description': 'd', 'cvss_v3': None, 'cvss_v2': None,
                          'severity': 'UNKNOWN', 'published': '', 'cwes': [], 'references': []}])
    f = [x for x in enrichment.enrich_open_ports('10.0.0.5', OPEN_SSH, cve_lookup=lookup,
                                                 fingerprint=False, check_tls=False)
         if x['category'] == 'cve'][0]
    assert f['severity'] == 'MEDIUM' and f['cvss_score'] is None


# ---------- SSL/TLS against a local server ----------

def make_cert(tmp_path, *, not_after, ip='127.0.0.1'):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'saf-test')])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=400)).not_valid_after(now + not_after)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / 'c.pem', tmp_path / 'k.pem'
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return cert_file, key_file


@pytest.fixture
def tls_server(tmp_path):
    servers = []

    def start(not_after):
        cert_file, key_file = make_cert(tmp_path, not_after=not_after)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        sock.listen(5)
        servers.append(sock)

        def serve():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True) as s:
                        s.recv(1)
                except (ssl.SSLError, OSError):
                    pass

        threading.Thread(target=serve, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for s in servers:
        s.close()


def titles(result):
    return [f['title'] for f in result['findings']]


def test_ssl_self_signed_ip_cert(tls_server):
    port = tls_server(dt.timedelta(days=200))
    result = SSLAnalyzer().run('127.0.0.1', port)
    assert 'error' not in result
    assert 'Self-Signed Certificate' in titles(result)
    assert 'Certificate Hostname Mismatch' not in titles(result)  # IP SAN matches
    assert 'SSL Certificate Expiring Soon' not in titles(result)


def test_ssl_expired_cert_not_also_expiring_soon(tls_server):
    port = tls_server(dt.timedelta(days=-3))
    t = titles(SSLAnalyzer().run('127.0.0.1', port))
    assert 'Expired SSL Certificate' in t
    assert 'SSL Certificate Expiring Soon' not in t


def test_enrich_runs_tls_checks_on_tls_ports(tls_server):
    port = tls_server(dt.timedelta(days=10))
    findings = enrichment.enrich_open_ports(
        '127.0.0.1', [{'port': port, 'service': 'unknown', 'banner': None}],
        cve_lookup=FakeLookup([]), fingerprint=False, tls_ports=[port])
    tls = [f for f in findings if f['category'] == 'ssl']
    assert {'SSL Certificate Expiring Soon', 'Self-Signed Certificate'} <= {f['title'] for f in tls}
    assert all(f['port'] == port and f['target'] == '127.0.0.1' for f in tls)


# ---------- end to end through execute_scan ----------

def test_vulnerability_scan_stores_cve_fields(monkeypatch):
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()
    user = UserCRUD.create(db, email='a@example.com', username='a', hashed_password='x')

    monkeypatch.setattr(scans, 'scan_ports', lambda target, config, cancel_check=None: (
        {'target': target, 'open_ports': OPEN_SSH}, []))
    lookup = FakeLookup([{'cve_id': 'CVE-2', 'description': 'd', 'cvss_v3': 9.8, 'cvss_v2': None,
                          'severity': 'CRITICAL', 'published': '', 'cwes': [], 'references': []}])
    monkeypatch.setattr(enrichment, 'nvd_lookup', lookup)
    monkeypatch.setattr(enrichment, 'ServiceScanner', None)  # no network fingerprinting

    scan = ScanCRUD.create(db, name='v', scan_type=ScanType.VULNERABILITY_SCAN,
                           target='10.0.0.5', user_id=user.id)
    scans.execute_scan(scan.id, factory)

    db.expire_all()
    cve = db.query(Finding).filter(Finding.cve_id == 'CVE-2').one()
    assert (cve.cvss_score, cve.port, cve.service, cve.severity) == (9.8, 22, 'SSH', Severity.CRITICAL)
    assert ScanCRUD.get_by_id(db, scan.id).critical_count >= 1


def test_mapper_findings_keep_port_and_service(monkeypatch):
    """Findings built by Finding.to_dict nest port/service under metadata (old bug B4)."""
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()
    user = UserCRUD.create(db, email='a@example.com', username='a', hashed_password='x')
    monkeypatch.setattr(scans, 'run_port_scan', lambda target, config, cancel_check=None: [
        {'title': 'Redis Cache Exposed', 'severity': 'CRITICAL', 'category': 'vulnerability',
         'metadata': {'port': 6379, 'service': 'Redis', 'target': '10.0.0.5', 'vuln_id': 'VULN-REDIS-001'}}])

    scan = ScanCRUD.create(db, name='p', scan_type=ScanType.PORT_SCAN, target='10.0.0.5', user_id=user.id)
    scans.execute_scan(scan.id, factory)
    db.expire_all()
    f = db.query(Finding).one()
    assert (f.port, f.service, f.target) == (6379, 'Redis', '10.0.0.5')
    assert f.extra_data['vuln_id'] == 'VULN-REDIS-001'
