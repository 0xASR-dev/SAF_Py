"""
Vulnerability Enrichment for SAF-Py
===================================

Turns open ports into evidence-based findings:

1. Identify product and version from the service banner.
2. Look up CVEs for that version in the NVD (by CPE).
3. Check certificates and protocol on TLS ports.
"""

import re
from typing import Any, Dict, List, Optional

from saf_py.config.settings import Settings
from saf_py.core.logger import get_logger
from saf_py.modules.scanner.cve_lookup import CVELookup, cve_lookup as nvd_lookup
from saf_py.modules.scanner.port_scanner import ServiceScanner
from saf_py.modules.scanner.ssl_analyzer import SSLAnalyzer


logger = get_logger('saf_py.enrichment')

DEFAULT_TLS_PORTS = [443, 465, 636, 853, 993, 995, 8443]

# (product name, banner regex with the version in group 1, NVD CPE prefixes, required service)
PRODUCT_RULES = [
    ('OpenSSH', r'OpenSSH[_-](\d+\.\d+)', ['cpe:2.3:a:openbsd:openssh'], None),
    ('Apache HTTP Server', r'Apache/(\d+\.\d+\.\d+)', ['cpe:2.3:a:apache:http_server'], None),
    ('nginx', r'nginx/(\d+\.\d+\.\d+)', ['cpe:2.3:a:f5:nginx', 'cpe:2.3:a:nginx:nginx'], None),
    ('Microsoft IIS', r'Microsoft-IIS/(\d+\.\d+)',
     ['cpe:2.3:a:microsoft:internet_information_services'], None),
    ('vsftpd', r'vsFTPd (\d+\.\d+\.\d+)', ['cpe:2.3:a:vsftpd_project:vsftpd'], None),
    ('ProFTPD', r'ProFTPD (\d+\.\d+\.\d+[a-z]?)', ['cpe:2.3:a:proftpd:proftpd'], None),
    ('Exim', r'Exim (\d+\.\d+(?:\.\d+)?)', ['cpe:2.3:a:exim:exim'], None),
    ('MariaDB', r'(\d+\.\d+\.\d+)-MariaDB', ['cpe:2.3:a:mariadb:mariadb'], None),
    # MySQL's handshake has only a bare version, so trust it on the MySQL port only
    ('MySQL', r'(?<![\d.])(\d+\.\d+\.\d+)', ['cpe:2.3:a:oracle:mysql'], 'MySQL'),
]


def identify_product(banner: Optional[str], service: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Identify product and version from a service banner.

    Returns:
        {'name', 'version', 'cpes'} with full CPE match strings, or None
    """
    if not banner:
        return None
    for name, pattern, cpes, needs_service in PRODUCT_RULES:
        if needs_service and service != needs_service:
            continue
        match = re.search(pattern, banner)
        if match:
            version = match.group(1)
            return {'name': name, 'version': version,
                    'cpes': [f"{prefix}:{version}" for prefix in cpes]}
    return None


def _severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return 'MEDIUM'  # unscored: worth a look, not proof of high risk
    return CVELookup.get_severity_from_cvss(score)


def _cve_findings(target, port_info, product, lookup, max_cves) -> List[Dict[str, Any]]:
    """CVE findings for one identified product, or a note when NVD is unavailable."""
    port, service = port_info['port'], port_info.get('service')
    label = f"{product['name']} {product['version']}"
    base = {'target': target, 'port': port, 'service': service}

    matches, failed = {}, False
    for cpe in product['cpes']:
        result = lookup.search_by_cpe(cpe)
        if result is None:
            failed = True
            continue
        for cve in result:
            matches.setdefault(cve['cve_id'], cve)

    if failed and not matches:
        return [{**base,
                 'title': f"CVE lookup unavailable for {label}",
                 'description': 'The NVD API could not be reached or refused the request '
                                '(rate limit or network). Re-run the scan later or set NVD_API_KEY.',
                 'severity': 'INFO', 'category': 'cve_lookup'}]

    def score(cve):
        return cve.get('cvss_v3') if cve.get('cvss_v3') is not None else cve.get('cvss_v2')

    ranked = sorted(matches.values(), key=lambda c: score(c) or 0, reverse=True)
    findings = []
    for cve in ranked[:max_cves]:
        cvss = score(cve)
        refs = cve.get('references') or []
        findings.append({
            **base,
            'title': f"{cve['cve_id']} in {label}",
            'description': (cve.get('description') or '')[:800] +
                           ' (Matched on the reported version; distribution backports may '
                           'already fix this. Confirm with the vendor advisory.)',
            'severity': _severity_from_score(cvss),
            'category': 'cve',
            'evidence': f"Banner on port {port}: {(port_info.get('banner') or '')[:200]}",
            'recommendation': f"Upgrade {product['name']} beyond {product['version']} or apply the "
                              f"vendor patch." + (f" Reference: {refs[0]}" if refs else ''),
            'cve_id': cve['cve_id'],
            'cvss_score': cvss,
            'extra_data': {'cpes': product['cpes'], 'cwes': cve.get('cwes', []),
                           'published': cve.get('published'), 'references': refs},
        })

    if ranked:
        findings.append({
            **base,
            'title': f"{len(ranked)} known CVEs for {label}",
            'description': f"NVD lists {len(ranked)} CVEs affecting {label}; "
                           f"the {min(len(ranked), max_cves)} highest-scored are reported individually.",
            'severity': 'INFO', 'category': 'cve_summary',
            'extra_data': {'cve_ids': [c['cve_id'] for c in ranked]},
        })
    return findings


def _tls_findings(target: str, port: int, service: Optional[str]) -> List[Dict[str, Any]]:
    result = SSLAnalyzer().run(target, port)
    if result.get('error'):
        logger.info(f"TLS check skipped on {target}:{port}: {result['error']}")
        return []
    findings = []
    for f in result['findings']:
        findings.append({**f, 'target': target, 'port': port, 'service': service,
                         'evidence': f"{result.get('protocol')} / "
                                     f"{(result.get('cipher_info') or {}).get('name')}",
                         'extra_data': {'certificate': result.get('certificate')}})
    return findings


def enrich_open_ports(
    target: str,
    open_ports: List[Dict[str, Any]],
    cve_lookup=None,
    cve_enabled: Optional[bool] = None,
    max_cves: Optional[int] = None,
    fingerprint: bool = True,
    check_tls: bool = True,
    tls_ports: Optional[List[int]] = None,
    cancel_check=None,
) -> List[Dict[str, Any]]:
    """
    Build version, CVE and TLS findings for open ports from a port scan.

    Args:
        target: Host that was scanned
        open_ports: PortScanner 'open_ports' entries (port, service, banner)
        cve_lookup: Object with search_by_cpe(cpe) -> list | None (default: NVD client)
        cve_enabled / max_cves / tls_ports: default to config.yaml `scanner:` settings
        fingerprint: Probe ports that gave no banner during the port scan
        check_tls: Run SSL/TLS checks on TLS ports
        cancel_check: Callable returning True to stop early (NVD lookups can be slow)
    """
    settings = Settings()
    lookup = cve_lookup or nvd_lookup
    if cve_enabled is None:
        cve_enabled = settings.get('scanner.cve_lookup', True)
    max_cves = max_cves or settings.get('scanner.max_cves_per_service', 10)
    tls_ports = set(tls_ports or settings.get('scanner.tls_ports', DEFAULT_TLS_PORTS))

    findings = []
    for port_info in open_ports:
        if cancel_check and cancel_check():
            break
        port, service = port_info['port'], port_info.get('service')

        if check_tls and port in tls_ports:
            findings.extend(_tls_findings(target, port, service))
            continue  # plain-text banners are meaningless on TLS ports

        banner = port_info.get('banner')
        if not banner and fingerprint and ServiceScanner is not None:
            probe = ServiceScanner()._probe_service(target, port)
            banner = (probe or {}).get('banner')
            port_info = {**port_info, 'banner': banner}

        product = identify_product(banner, service)
        if not product:
            continue

        findings.append({
            'title': f"{product['name']} {product['version']} detected on port {port}",
            'description': f"Service banner identifies {product['name']} version {product['version']}.",
            'severity': 'INFO', 'category': 'service_version',
            'evidence': (banner or '')[:200], 'target': target, 'port': port, 'service': service,
            'extra_data': {'cpes': product['cpes']},
        })
        if cve_enabled:
            findings.extend(_cve_findings(target, port_info, product, lookup, max_cves))

    return findings
