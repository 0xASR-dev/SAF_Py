"""
Dashboard Routes for SAF-Py API
===============================

Aggregated statistics and overview data for the dashboard.
"""

from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import func

from saf_py.database.connection import get_db
from saf_py.database.models import User, Scan, Finding, Alert, ScanStatus, Severity
from api.routes.auth import get_current_user


router = APIRouter()


# ============== Schemas ==============

class DashboardStats(BaseModel):
    total_scans: int
    completed_scans: int
    running_scans: int
    failed_scans: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    total_alerts: int
    unacknowledged_alerts: int
    average_risk_score: float


class RecentScan(BaseModel):
    id: int
    name: str
    scan_type: str
    status: str
    target: str
    total_findings: int
    risk_score: float
    created_at: datetime


class SeverityDistribution(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class ScanTrend(BaseModel):
    date: str
    count: int


# ============== Routes ==============

@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get dashboard statistics."""
    # Scan stats
    total_scans = db.query(func.count(Scan.id)).filter(Scan.user_id == current_user.id).scalar()
    completed_scans = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.status == ScanStatus.COMPLETED
    ).scalar()
    running_scans = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.status == ScanStatus.RUNNING
    ).scalar()
    failed_scans = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.status == ScanStatus.FAILED
    ).scalar()
    
    # Get user's scan IDs
    user_scan_ids = [s.id for s in db.query(Scan.id).filter(Scan.user_id == current_user.id).all()]
    
    # Finding stats
    if user_scan_ids:
        total_findings = db.query(func.count(Finding.id)).filter(Finding.scan_id.in_(user_scan_ids)).scalar()
        critical_findings = db.query(func.count(Finding.id)).filter(
            Finding.scan_id.in_(user_scan_ids),
            Finding.severity == Severity.CRITICAL
        ).scalar()
        high_findings = db.query(func.count(Finding.id)).filter(
            Finding.scan_id.in_(user_scan_ids),
            Finding.severity == Severity.HIGH
        ).scalar()
        medium_findings = db.query(func.count(Finding.id)).filter(
            Finding.scan_id.in_(user_scan_ids),
            Finding.severity == Severity.MEDIUM
        ).scalar()
        low_findings = db.query(func.count(Finding.id)).filter(
            Finding.scan_id.in_(user_scan_ids),
            Finding.severity == Severity.LOW
        ).scalar()
    else:
        total_findings = critical_findings = high_findings = medium_findings = low_findings = 0
    
    # Alert stats
    own_alerts = db.query(func.count(Alert.id)).filter(Alert.user_id == current_user.id)
    total_alerts = own_alerts.scalar()
    unacknowledged_alerts = own_alerts.filter(Alert.acknowledged == False).scalar()
    
    # Average risk score
    avg_risk = db.query(func.avg(Scan.risk_score)).filter(
        Scan.user_id == current_user.id,
        Scan.status == ScanStatus.COMPLETED
    ).scalar() or 0.0
    
    return DashboardStats(
        total_scans=total_scans or 0,
        completed_scans=completed_scans or 0,
        running_scans=running_scans or 0,
        failed_scans=failed_scans or 0,
        total_findings=total_findings or 0,
        critical_findings=critical_findings or 0,
        high_findings=high_findings or 0,
        medium_findings=medium_findings or 0,
        low_findings=low_findings or 0,
        total_alerts=total_alerts or 0,
        unacknowledged_alerts=unacknowledged_alerts or 0,
        average_risk_score=round(avg_risk, 2)
    )


@router.get("/recent-scans", response_model=List[RecentScan])
async def get_recent_scans(
    limit: int = 10,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get recent scans."""
    scans = db.query(Scan).filter(
        Scan.user_id == current_user.id
    ).order_by(Scan.created_at.desc()).limit(limit).all()
    
    return [
        RecentScan(
            id=s.id,
            name=s.name,
            scan_type=s.scan_type.value,
            status=s.status.value,
            target=s.target,
            total_findings=s.total_findings,
            risk_score=s.risk_score,
            created_at=s.created_at
        )
        for s in scans
    ]


@router.get("/severity-distribution", response_model=SeverityDistribution)
async def get_severity_distribution(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get finding severity distribution."""
    user_scan_ids = [s.id for s in db.query(Scan.id).filter(Scan.user_id == current_user.id).all()]
    
    if not user_scan_ids:
        return SeverityDistribution(critical=0, high=0, medium=0, low=0, info=0)
    
    critical = db.query(func.count(Finding.id)).filter(
        Finding.scan_id.in_(user_scan_ids),
        Finding.severity == Severity.CRITICAL
    ).scalar() or 0
    
    high = db.query(func.count(Finding.id)).filter(
        Finding.scan_id.in_(user_scan_ids),
        Finding.severity == Severity.HIGH
    ).scalar() or 0
    
    medium = db.query(func.count(Finding.id)).filter(
        Finding.scan_id.in_(user_scan_ids),
        Finding.severity == Severity.MEDIUM
    ).scalar() or 0
    
    low = db.query(func.count(Finding.id)).filter(
        Finding.scan_id.in_(user_scan_ids),
        Finding.severity == Severity.LOW
    ).scalar() or 0
    
    info = db.query(func.count(Finding.id)).filter(
        Finding.scan_id.in_(user_scan_ids),
        Finding.severity == Severity.INFO
    ).scalar() or 0
    
    return SeverityDistribution(
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        info=info
    )


@router.get("/scan-trends", response_model=List[ScanTrend])
async def get_scan_trends(
    days: int = 7,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get scan trends over time."""
    trends = []
    
    for i in range(days - 1, -1, -1):
        date = datetime.utcnow().date() - timedelta(days=i)
        next_date = date + timedelta(days=1)
        
        count = db.query(func.count(Scan.id)).filter(
            Scan.user_id == current_user.id,
            Scan.created_at >= datetime.combine(date, datetime.min.time()),
            Scan.created_at < datetime.combine(next_date, datetime.min.time())
        ).scalar() or 0
        
        trends.append(ScanTrend(
            date=date.isoformat(),
            count=count
        ))
    
    return trends
