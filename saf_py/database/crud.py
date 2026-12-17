"""
CRUD Operations for SAF-Py Database
====================================

Create, Read, Update, Delete operations for all models.
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, desc

from saf_py.database.models import (
    User, Scan, Finding, Alert, ScheduledScan, ScanReport,
    ScanStatus, ScanType, Severity
)


# ============== User CRUD ==============

class UserCRUD:
    """CRUD operations for User model."""
    
    @staticmethod
    def create(db: Session, email: str, username: str, hashed_password: str, 
               full_name: str = None, is_admin: bool = False) -> User:
        """Create a new user."""
        user = User(
            email=email,
            username=username,
            hashed_password=hashed_password,
            full_name=full_name,
            is_admin=is_admin
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user
    
    @staticmethod
    def get_by_id(db: Session, user_id: int) -> Optional[User]:
        """Get user by ID."""
        return db.query(User).filter(User.id == user_id).first()
    
    @staticmethod
    def get_by_email(db: Session, email: str) -> Optional[User]:
        """Get user by email."""
        return db.query(User).filter(User.email == email).first()
    
    @staticmethod
    def get_by_username(db: Session, username: str) -> Optional[User]:
        """Get user by username."""
        return db.query(User).filter(User.username == username).first()
    
    @staticmethod
    def get_all(db: Session, skip: int = 0, limit: int = 100) -> List[User]:
        """Get all users with pagination."""
        return db.query(User).offset(skip).limit(limit).all()
    
    @staticmethod
    def update(db: Session, user_id: int, **kwargs) -> Optional[User]:
        """Update user fields."""
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            for key, value in kwargs.items():
                if hasattr(user, key):
                    setattr(user, key, value)
            db.commit()
            db.refresh(user)
        return user
    
    @staticmethod
    def delete(db: Session, user_id: int) -> bool:
        """Delete a user."""
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            db.delete(user)
            db.commit()
            return True
        return False


# ============== Scan CRUD ==============

class ScanCRUD:
    """CRUD operations for Scan model."""
    
    @staticmethod
    def create(db: Session, name: str, scan_type: ScanType, target: str,
               user_id: int, config: Dict = None,
               scheduled_scan_id: int = None) -> Scan:
        """Create a new scan."""
        scan = Scan(
            scheduled_scan_id=scheduled_scan_id,
            name=name,
            scan_type=scan_type,
            target=target,
            user_id=user_id,
            config=config or {},
            status=ScanStatus.PENDING
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan
    
    @staticmethod
    def get_by_id(db: Session, scan_id: int) -> Optional[Scan]:
        """Get scan by ID."""
        return db.query(Scan).filter(Scan.id == scan_id).first()
    
    @staticmethod
    def get_user_scans(db: Session, user_id: int, skip: int = 0, 
                       limit: int = 50, status: ScanStatus = None) -> List[Scan]:
        """Get scans for a user, optionally filtered by status."""
        query = db.query(Scan).filter(Scan.user_id == user_id)
        if status:
            query = query.filter(Scan.status == status)
        return query.order_by(desc(Scan.created_at)).offset(skip).limit(limit).all()
    
    @staticmethod
    def get_all(db: Session, skip: int = 0, limit: int = 100,
                status: ScanStatus = None) -> List[Scan]:
        """Get all scans with optional status filter."""
        query = db.query(Scan)
        if status:
            query = query.filter(Scan.status == status)
        return query.order_by(desc(Scan.created_at)).offset(skip).limit(limit).all()
    
    @staticmethod
    def update_status(db: Session, scan_id: int, status: ScanStatus) -> Optional[Scan]:
        """Update scan status."""
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = status
            if status == ScanStatus.RUNNING:
                scan.started_at = datetime.utcnow()
            elif status in [ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED]:
                scan.completed_at = datetime.utcnow()
            db.commit()
            db.refresh(scan)
        return scan
    
    @staticmethod
    def update_results(db: Session, scan_id: int, total_findings: int,
                       severity_counts: Dict[str, int], risk_score: float) -> Optional[Scan]:
        """Update scan results summary."""
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.total_findings = total_findings
            scan.critical_count = severity_counts.get('CRITICAL', 0)
            scan.high_count = severity_counts.get('HIGH', 0)
            scan.medium_count = severity_counts.get('MEDIUM', 0)
            scan.low_count = severity_counts.get('LOW', 0)
            scan.info_count = severity_counts.get('INFO', 0)
            scan.risk_score = risk_score
            db.commit()
            db.refresh(scan)
        return scan
    
    @staticmethod
    def delete(db: Session, scan_id: int) -> bool:
        """Delete a scan and its findings."""
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            db.delete(scan)
            db.commit()
            return True
        return False


# ============== Finding CRUD ==============

class FindingCRUD:
    """CRUD operations for Finding model."""
    
    @staticmethod
    def create(db: Session, scan_id: int, title: str, description: str,
               severity: Severity, category: str = None, evidence: str = None,
               recommendation: str = None, extra_data: Dict = None,
               cve_id: str = None, cvss_score: float = None,
               target: str = None, port: int = None, service: str = None) -> Finding:
        """Create a new finding."""
        finding = Finding(
            scan_id=scan_id,
            title=title,
            description=description,
            severity=severity,
            category=category,
            evidence=evidence,
            recommendation=recommendation,
            extra_data=extra_data,
            cve_id=cve_id,
            cvss_score=cvss_score,
            target=target,
            port=port,
            service=service
        )
        db.add(finding)
        db.commit()
        db.refresh(finding)
        return finding
    
    @staticmethod
    def create_bulk(db: Session, findings_data: List[Dict]) -> List[Finding]:
        """Create multiple findings at once."""
        findings = []
        for data in findings_data:
            finding = Finding(**data)
            db.add(finding)
            findings.append(finding)
        db.commit()
        return findings
    
    @staticmethod
    def get_by_id(db: Session, finding_id: int) -> Optional[Finding]:
        """Get finding by ID."""
        return db.query(Finding).filter(Finding.id == finding_id).first()
    
    @staticmethod
    def get_by_scan(db: Session, scan_id: int, severity: Severity = None) -> List[Finding]:
        """Get findings for a scan."""
        query = db.query(Finding).filter(Finding.scan_id == scan_id)
        if severity:
            query = query.filter(Finding.severity == severity)
        return query.all()
    
    @staticmethod
    def get_by_severity(db: Session, severity: Severity, 
                        skip: int = 0, limit: int = 100) -> List[Finding]:
        """Get findings by severity."""
        return db.query(Finding)\
            .filter(Finding.severity == severity)\
            .offset(skip).limit(limit).all()
    
    @staticmethod
    def delete(db: Session, finding_id: int) -> bool:
        """Delete a finding."""
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if finding:
            db.delete(finding)
            db.commit()
            return True
        return False


# ============== Alert CRUD ==============

class AlertCRUD:
    """CRUD operations for Alert model."""
    
    @staticmethod
    def create(db: Session, title: str, message: str, severity: Severity,
               category: str = None, source: str = None, extra_data: Dict = None,
               finding_id: int = None, scan_id: int = None, user_id: int = None) -> Alert:
        """Create a new alert."""
        alert = Alert(
            user_id=user_id,
            title=title,
            message=message,
            severity=severity,
            category=category,
            source=source,
            extra_data=extra_data,
            finding_id=finding_id,
            scan_id=scan_id
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        return alert
    
    @staticmethod
    def get_by_id(db: Session, alert_id: int) -> Optional[Alert]:
        """Get alert by ID."""
        return db.query(Alert).filter(Alert.id == alert_id).first()
    
    @staticmethod
    def get_unacknowledged(db: Session, skip: int = 0, limit: int = 100,
                           user_id: int = None) -> List[Alert]:
        """Get unacknowledged alerts, optionally for one owner."""
        return AlertCRUD.get_all(db, skip, limit, acknowledged=False, user_id=user_id)

    @staticmethod
    def get_all(db: Session, skip: int = 0, limit: int = 100,
                severity: Severity = None, acknowledged: bool = None,
                user_id: int = None) -> List[Alert]:
        """Get all alerts with filters, optionally for one owner."""
        query = db.query(Alert)
        if user_id is not None:
            query = query.filter(Alert.user_id == user_id)
        if severity:
            query = query.filter(Alert.severity == severity)
        if acknowledged is not None:
            query = query.filter(Alert.acknowledged == acknowledged)
        return query.order_by(desc(Alert.created_at)).offset(skip).limit(limit).all()
    
    @staticmethod
    def acknowledge(db: Session, alert_id: int, user_id: int) -> Optional[Alert]:
        """Acknowledge an alert."""
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if alert:
            alert.acknowledged = True
            alert.acknowledged_by = user_id
            alert.acknowledged_at = datetime.utcnow()
            db.commit()
            db.refresh(alert)
        return alert
    
    @staticmethod
    def mark_email_sent(db: Session, alert_id: int) -> Optional[Alert]:
        """Mark alert as email sent."""
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if alert:
            alert.email_sent = True
            alert.email_sent_at = datetime.utcnow()
            db.commit()
            db.refresh(alert)
        return alert
    
    @staticmethod
    def delete(db: Session, alert_id: int) -> bool:
        """Delete an alert."""
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if alert:
            db.delete(alert)
            db.commit()
            return True
        return False


# ============== ScheduledScan CRUD ==============

class ScheduledScanCRUD:
    """CRUD operations for ScheduledScan model."""
    
    @staticmethod
    def create(db: Session, name: str, scan_type: ScanType, target: str,
               cron_expression: str, user_id: int, config: Dict = None) -> ScheduledScan:
        """Create a new scheduled scan."""
        scheduled = ScheduledScan(
            name=name,
            scan_type=scan_type,
            target=target,
            cron_expression=cron_expression,
            user_id=user_id,
            config=config or {}
        )
        db.add(scheduled)
        db.commit()
        db.refresh(scheduled)
        return scheduled
    
    @staticmethod
    def get_by_id(db: Session, scheduled_id: int) -> Optional[ScheduledScan]:
        """Get scheduled scan by ID."""
        return db.query(ScheduledScan).filter(ScheduledScan.id == scheduled_id).first()
    
    @staticmethod
    def get_active(db: Session) -> List[ScheduledScan]:
        """Get all active scheduled scans."""
        return db.query(ScheduledScan)\
            .filter(ScheduledScan.is_active == True)\
            .all()
    
    @staticmethod
    def get_all(db: Session, skip: int = 0, limit: int = 100, user_id: int = None,
                active_only: bool = False) -> List[ScheduledScan]:
        """Get scheduled scans, optionally for one owner and/or active only."""
        query = db.query(ScheduledScan)
        if user_id is not None:
            query = query.filter(ScheduledScan.user_id == user_id)
        if active_only:
            query = query.filter(ScheduledScan.is_active == True)
        return query.offset(skip).limit(limit).all()
    
    @staticmethod
    def update(db: Session, scheduled_id: int, **kwargs) -> Optional[ScheduledScan]:
        """Update scheduled scan."""
        scheduled = db.query(ScheduledScan).filter(ScheduledScan.id == scheduled_id).first()
        if scheduled:
            for key, value in kwargs.items():
                if hasattr(scheduled, key):
                    setattr(scheduled, key, value)
            db.commit()
            db.refresh(scheduled)
        return scheduled
    
    @staticmethod
    def update_last_run(db: Session, scheduled_id: int, next_run: datetime = None) -> Optional[ScheduledScan]:
        """Update last run time and increment counter."""
        scheduled = db.query(ScheduledScan).filter(ScheduledScan.id == scheduled_id).first()
        if scheduled:
            scheduled.last_run_at = datetime.utcnow()
            scheduled.run_count += 1
            if next_run:
                scheduled.next_run_at = next_run
            db.commit()
            db.refresh(scheduled)
        return scheduled
    
    @staticmethod
    def toggle_active(db: Session, scheduled_id: int) -> Optional[ScheduledScan]:
        """Toggle scheduled scan active status."""
        scheduled = db.query(ScheduledScan).filter(ScheduledScan.id == scheduled_id).first()
        if scheduled:
            scheduled.is_active = not scheduled.is_active
            db.commit()
            db.refresh(scheduled)
        return scheduled
    
    @staticmethod
    def delete(db: Session, scheduled_id: int) -> bool:
        """Delete a scheduled scan."""
        scheduled = db.query(ScheduledScan).filter(ScheduledScan.id == scheduled_id).first()
        if scheduled:
            db.delete(scheduled)
            db.commit()
            return True
        return False
