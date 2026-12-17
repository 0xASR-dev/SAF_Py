"""
Scan Routes for SAF-Py API
==========================

CRUD and execution endpoints for security scans.
"""

import asyncio
import time
from datetime import datetime
from typing import List, Optional
from enum import Enum

from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session

from saf_py.database.connection import get_db
from saf_py.database.crud import ScanCRUD, FindingCRUD, AlertCRUD
from saf_py.database.models import User, Scan, Finding, Alert, ScanType, ScanStatus, Severity
from api.routes.auth import get_current_user
from api.routes.reports import delete_scan_reports
from saf_py.config.settings import Settings
from saf_py.core.logger import get_logger
from saf_py.utils.helpers import check_log_path, check_scan_host, risk_score

# Import scan modules
from saf_py.modules.scanner import PortScanner, VulnerabilityMapper
from saf_py.modules.scanner.enrichment import enrich_open_ports
from saf_py.modules.log_analyzer import LogParser, ThreatDetector
from saf_py.modules.network_monitor import TrafficAnalyzer
from saf_py.modules.ml_engine import AnomalyDetector


router = APIRouter()
logger = get_logger('saf_py.api.scans')

HOST_SCAN_TYPES = {ScanType.PORT_SCAN, ScanType.VULNERABILITY_SCAN, ScanType.FULL_SCAN}


def validate_target(scan_type: ScanType, target: str, config: Optional[dict]) -> str:
    """
    Enforce the scan target allowlist from config.yaml (`api:` section).

    Returns the target to store (log paths come back resolved). For full
    scans, config['log_path'] is checked and resolved in place.
    Raises HTTP 400 when a target is not allowed.
    """
    settings = Settings()
    log_dirs = settings.get('api.allowed_log_dirs')
    try:
        if scan_type == ScanType.LOG_ANALYSIS:
            return check_log_path(target, log_dirs)
        if scan_type in HOST_SCAN_TYPES:
            check_scan_host(target, settings.get('api.allowed_scan_networks'))
            if scan_type == ScanType.FULL_SCAN and config and config.get('log_path'):
                config['log_path'] = check_log_path(config['log_path'], log_dirs)
        return target
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


# ============== Schemas ==============

class ScanCreate(BaseModel):
    name: str
    scan_type: str  # port_scan, vulnerability_scan, log_analysis, network_monitor, full_scan
    target: str
    config: Optional[dict] = None


class ScanResponse(BaseModel):
    id: int
    name: str
    scan_type: str
    status: str
    target: str
    config: Optional[dict]
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    risk_score: float
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    
    class Config:
        from_attributes = True


class FindingResponse(BaseModel):
    id: int
    title: str
    description: Optional[str]
    severity: str
    category: Optional[str]
    evidence: Optional[str]
    recommendation: Optional[str]
    cve_id: Optional[str]
    cvss_score: Optional[float]
    target: Optional[str]
    port: Optional[int]
    service: Optional[str]
    created_at: datetime
    
    class Config:
        from_attributes = True


# ============== Background Scan Execution ==============

ALERT_SEVERITIES = (Severity.CRITICAL, Severity.HIGH)


def execute_scan(scan_id: int, db_session_factory):
    """
    Execute a scan and store its results.

    Plain `def` on purpose: FastAPI runs sync background tasks in a worker
    thread, so blocking scanner code does not freeze the event loop.
    """
    db = db_session_factory()

    try:
        scan = ScanCRUD.get_by_id(db, scan_id)
        if not scan:
            return

        ScanCRUD.update_status(db, scan_id, ScanStatus.RUNNING)

        last_check = {'at': 0.0, 'cancelled': False}

        def is_cancelled():
            # Runners call this per port; hit the database at most twice a second
            now = time.monotonic()
            if now - last_check['at'] >= 0.5:
                db.refresh(scan)
                last_check.update(at=now, cancelled=scan.status == ScanStatus.CANCELLED)
            return last_check['cancelled']

        findings = []
        if scan.scan_type == ScanType.PORT_SCAN:
            findings = run_port_scan(scan.target, scan.config or {}, cancel_check=is_cancelled)
        elif scan.scan_type == ScanType.VULNERABILITY_SCAN:
            findings = run_vulnerability_scan(scan.target, scan.config or {}, cancel_check=is_cancelled)
        elif scan.scan_type == ScanType.LOG_ANALYSIS:
            findings = run_log_analysis(scan.target, scan.config or {}, cancel_check=is_cancelled)
        elif scan.scan_type == ScanType.NETWORK_MONITOR:
            findings = run_network_monitor(scan.config or {}, cancel_check=is_cancelled)
        elif scan.scan_type == ScanType.FULL_SCAN:
            findings = run_full_scan(scan.target, scan.config or {}, cancel_check=is_cancelled)

        # Cancelled while running: keep CANCELLED, discard results
        db.refresh(scan)
        if scan.status == ScanStatus.CANCELLED:
            return

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        worst = None

        for finding_data in findings:
            try:
                severity = Severity(str(finding_data.get('severity', 'info')).lower())
            except ValueError:
                severity = Severity.INFO
            severity_counts[severity.name] += 1
            if severity in ALERT_SEVERITIES and (worst is None or severity == Severity.CRITICAL):
                worst = severity

            # Module findings built with Finding.to_dict() keep location data under 'metadata'
            meta = finding_data.get('metadata') or {}
            FindingCRUD.create(
                db,
                scan_id=scan_id,
                title=finding_data.get('title', 'Unknown'),
                description=finding_data.get('description', ''),
                severity=severity,
                category=finding_data.get('category'),
                evidence=finding_data.get('evidence'),
                recommendation=finding_data.get('recommendation'),
                cve_id=finding_data.get('cve_id'),
                cvss_score=finding_data.get('cvss_score'),
                target=finding_data.get('target') or meta.get('target'),
                port=finding_data.get('port') or meta.get('port'),
                service=finding_data.get('service') or meta.get('service'),
                extra_data=finding_data.get('extra_data') or meta or None
            )

        ScanCRUD.update_results(db, scan_id, len(findings), severity_counts,
                                risk_score(severity_counts))
        ScanCRUD.update_status(db, scan_id, ScanStatus.COMPLETED)

        # One summary alert per scan (not one per finding) keeps the Alerts page readable
        if worst is not None:
            AlertCRUD.create(
                db,
                title=f"{worst.value.upper()} findings in scan '{scan.name}'",
                message=(f"{severity_counts['CRITICAL']} critical and {severity_counts['HIGH']} high "
                         f"severity findings on {scan.target or 'local system'}."),
                severity=worst,
                category='scan',
                source='scan',
                scan_id=scan_id,
                user_id=scan.user_id
            )

    except Exception:
        logger.exception("Scan %s failed", scan_id)
        db.rollback()
        # Findings commit one by one, so drop any saved before the failure
        db.query(Finding).filter(Finding.scan_id == scan_id).delete()
        db.query(Alert).filter(Alert.scan_id == scan_id).delete()
        db.commit()
        ScanCRUD.update_results(db, scan_id, 0, {}, 0.0)
        ScanCRUD.update_status(db, scan_id, ScanStatus.FAILED)
    finally:
        db.close()


def scan_ports(target: str, config: dict, cancel_check=None) -> tuple:
    """Port scan plus service-rule mapping. Returns (raw scanner results, findings)."""
    scanner = PortScanner(cancel_check=cancel_check)
    ports = config.get('ports', '1-1000')
    results = scanner.run(target=target, ports=ports)
    if cancel_check and cancel_check():
        return results, []
    
    findings = []
    for port_info in results.get('open_ports', []):
        findings.append({
            'title': f"Open Port: {port_info['port']}",
            'description': f"Port {port_info['port']} ({port_info.get('service', 'unknown')}) is open",
            'severity': 'INFO',
            'category': 'network',
            'port': port_info['port'],
            'service': port_info.get('service'),
            'target': target
        })
    
    # Run vulnerability mapping
    vuln_mapper = VulnerabilityMapper()
    vuln_results = vuln_mapper.run(results)
    findings.extend(vuln_results.get('vulnerabilities', []))
    
    return results, findings


def run_port_scan(target: str, config: dict, cancel_check=None) -> list:
    """Run port scan."""
    return scan_ports(target, config, cancel_check=cancel_check)[1]


def run_vulnerability_scan(target: str, config: dict, cancel_check=None) -> list:
    """Port scan, then version detection, NVD CVE lookup and TLS checks on open ports."""
    results, findings = scan_ports(target, config, cancel_check=cancel_check)
    if cancel_check and cancel_check():
        return []
    findings.extend(enrich_open_ports(target, results.get('open_ports', []),
                                      cancel_check=cancel_check))
    return findings


def run_log_analysis(log_path: str, config: dict, cancel_check=None) -> list:
    """Run log analysis."""
    if cancel_check and cancel_check():
        return []
    parser = LogParser()
    detector = ThreatDetector()
    
    parse_results = parser.run(log_path=log_path)
    if 'error' in parse_results:
        return []
    
    threat_results = detector.run(parse_results)
    findings = threat_results.get('findings', [])
    
    # Optional ML anomaly detection on the same parsed lines
    if config.get('ml') and not (cancel_check and cancel_check()):
        ml_results = AnomalyDetector().run(parse_results['dataframe'])
        findings.extend(ml_results.get('findings', []))
    return findings


def run_network_monitor(config: dict, cancel_check=None) -> list:
    """Run network monitoring."""
    if cancel_check and cancel_check():
        return []
    analyzer = TrafficAnalyzer()
    results = analyzer.run()
    return results.get('findings', [])


def run_full_scan(target: str, config: dict, cancel_check=None) -> list:
    """Run full security scan."""
    findings = []
    
    # Port scan with CVE / TLS enrichment
    findings.extend(run_vulnerability_scan(target, config, cancel_check=cancel_check))
    if cancel_check and cancel_check():
        return []
    
    # Network monitor
    findings.extend(run_network_monitor(config, cancel_check=cancel_check))
    if cancel_check and cancel_check():
        return []
    
    # Log analysis if path provided
    if config.get('log_path'):
        findings.extend(run_log_analysis(config['log_path'], config, cancel_check=cancel_check))
    
    return findings


# ============== Routes ==============

@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    scan_data: ScanCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create and start a new scan."""
    # Validate scan type
    try:
        scan_type = ScanType[scan_data.scan_type.upper()]
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan type: {scan_data.scan_type}"
        )

    target = validate_target(scan_type, scan_data.target, scan_data.config)

    # Create scan record
    scan = ScanCRUD.create(
        db,
        name=scan_data.name,
        scan_type=scan_type,
        target=target,
        user_id=current_user.id,
        config=scan_data.config
    )
    
    # Start scan in background
    from saf_py.database.connection import SessionLocal
    background_tasks.add_task(execute_scan, scan.id, SessionLocal)
    
    return ScanResponse(
        id=scan.id,
        name=scan.name,
        scan_type=scan.scan_type.value,
        status=scan.status.value,
        target=scan.target,
        config=scan.config,
        total_findings=0,
        critical_count=0,
        high_count=0,
        medium_count=0,
        low_count=0,
        info_count=0,
        risk_score=0.0,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at
    )


@router.get("/", response_model=List[ScanResponse])
async def list_scans(
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List user's scans."""
    scan_status = None
    if status:
        try:
            scan_status = ScanStatus[status.upper()]
        except KeyError:
            pass

    scans = ScanCRUD.get_user_scans(db, current_user.id, skip, limit, scan_status)
    
    return [
        ScanResponse(
            id=s.id,
            name=s.name,
            scan_type=s.scan_type.value,
            status=s.status.value,
            target=s.target,
            config=s.config,
            total_findings=s.total_findings,
            critical_count=s.critical_count,
            high_count=s.high_count,
            medium_count=s.medium_count,
            low_count=s.low_count,
            info_count=s.info_count,
            risk_score=s.risk_score,
            created_at=s.created_at,
            started_at=s.started_at,
            completed_at=s.completed_at
        )
        for s in scans
    ]


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get scan by ID."""
    scan = ScanCRUD.get_by_id(db, scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    if scan.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    return ScanResponse(
        id=scan.id,
        name=scan.name,
        scan_type=scan.scan_type.value,
        status=scan.status.value,
        target=scan.target,
        config=scan.config,
        total_findings=scan.total_findings,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        medium_count=scan.medium_count,
        low_count=scan.low_count,
        info_count=scan.info_count,
        risk_score=scan.risk_score,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at
    )


@router.get("/{scan_id}/findings", response_model=List[FindingResponse])
async def get_scan_findings(
    scan_id: int,
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get findings for a scan."""
    scan = ScanCRUD.get_by_id(db, scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    if scan.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    sev_filter = None
    if severity:
        try:
            sev_filter = Severity(severity.lower())
        except ValueError:
            pass
    
    findings = FindingCRUD.get_by_scan(db, scan_id, sev_filter)
    
    return [
        FindingResponse(
            id=f.id,
            title=f.title,
            description=f.description,
            severity=f.severity.value,
            category=f.category,
            evidence=f.evidence,
            recommendation=f.recommendation,
            cve_id=f.cve_id,
            cvss_score=f.cvss_score,
            target=f.target,
            port=f.port,
            service=f.service,
            created_at=f.created_at
        )
        for f in findings
    ]


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a scan."""
    scan = ScanCRUD.get_by_id(db, scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    if scan.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    delete_scan_reports(scan)
    ScanCRUD.delete(db, scan_id)
    return None


@router.post("/{scan_id}/cancel")
async def cancel_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Cancel a running scan."""
    scan = ScanCRUD.get_by_id(db, scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )

    if scan.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )

    if scan.status != ScanStatus.RUNNING:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scan is not running"
        )
    
    ScanCRUD.update_status(db, scan_id, ScanStatus.CANCELLED)
    
    return {"message": "Scan cancelled"}
