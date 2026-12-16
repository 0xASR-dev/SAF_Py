"""
Alert Routes for SAF-Py API
===========================

CRUD endpoints for security alerts.
"""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from saf_py.database.connection import get_db
from saf_py.database.crud import AlertCRUD
from saf_py.database.models import User, Severity
from api.routes.auth import get_current_user


router = APIRouter()


# ============== Schemas ==============

class AlertCreate(BaseModel):
    title: str
    message: str
    severity: str
    category: Optional[str] = None
    source: Optional[str] = None
    extra_data: Optional[dict] = None
    finding_id: Optional[int] = None
    scan_id: Optional[int] = None


class AlertResponse(BaseModel):
    id: int
    title: str
    message: str
    severity: str
    category: Optional[str]
    source: Optional[str]
    acknowledged: bool
    acknowledged_at: Optional[datetime]
    email_sent: bool
    email_sent_at: Optional[datetime]
    extra_data: Optional[dict]
    finding_id: Optional[int]
    scan_id: Optional[int]
    created_at: datetime
    
    class Config:
        from_attributes = True


class AlertStats(BaseModel):
    total: int
    unacknowledged: int
    critical: int
    high: int
    medium: int
    low: int
    info: int


# ============== Helpers ==============

def get_owned_alert(db: Session, alert_id: int, user: User):
    """Return the alert if it exists and belongs to user (or user is admin)."""
    alert = AlertCRUD.get_by_id(db, alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if alert.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
    return alert


# ============== Routes ==============

@router.post("/", response_model=AlertResponse, status_code=status.HTTP_201_CREATED)
async def create_alert(
    alert_data: AlertCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new alert."""
    try:
        severity = Severity(alert_data.severity.lower())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid severity: {alert_data.severity}"
        )
    
    alert = AlertCRUD.create(
        db,
        title=alert_data.title,
        message=alert_data.message,
        severity=severity,
        category=alert_data.category,
        source=alert_data.source,
        extra_data=alert_data.extra_data,
        finding_id=alert_data.finding_id,
        scan_id=alert_data.scan_id,
        user_id=current_user.id
    )
    
    return AlertResponse(
        id=alert.id,
        title=alert.title,
        message=alert.message,
        severity=alert.severity.value,
        category=alert.category,
        source=alert.source,
        acknowledged=alert.acknowledged,
        acknowledged_at=alert.acknowledged_at,
        email_sent=alert.email_sent,
        email_sent_at=alert.email_sent_at,
        extra_data=alert.extra_data,
        finding_id=alert.finding_id,
        scan_id=alert.scan_id,
        created_at=alert.created_at
    )


@router.get("/", response_model=List[AlertResponse])
async def list_alerts(
    skip: int = 0,
    limit: int = 50,
    severity: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List alerts with filters."""
    sev_filter = None
    if severity:
        try:
            sev_filter = Severity(severity.lower())
        except ValueError:
            pass
    
    alerts = AlertCRUD.get_all(db, skip, limit, sev_filter, acknowledged, user_id=current_user.id)
    
    return [
        AlertResponse(
            id=a.id,
            title=a.title,
            message=a.message,
            severity=a.severity.value,
            category=a.category,
            source=a.source,
            acknowledged=a.acknowledged,
            acknowledged_at=a.acknowledged_at,
            email_sent=a.email_sent,
            email_sent_at=a.email_sent_at,
            extra_data=a.extra_data,
            finding_id=a.finding_id,
            scan_id=a.scan_id,
            created_at=a.created_at
        )
        for a in alerts
    ]


@router.get("/unacknowledged", response_model=List[AlertResponse])
async def list_unacknowledged(
    skip: int = 0,
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List unacknowledged alerts."""
    alerts = AlertCRUD.get_unacknowledged(db, skip, limit, user_id=current_user.id)
    
    return [
        AlertResponse(
            id=a.id,
            title=a.title,
            message=a.message,
            severity=a.severity.value,
            category=a.category,
            source=a.source,
            acknowledged=a.acknowledged,
            acknowledged_at=a.acknowledged_at,
            email_sent=a.email_sent,
            email_sent_at=a.email_sent_at,
            extra_data=a.extra_data,
            finding_id=a.finding_id,
            scan_id=a.scan_id,
            created_at=a.created_at
        )
        for a in alerts
    ]


@router.get("/stats", response_model=AlertStats)
async def get_alert_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get alert statistics."""
    all_alerts = AlertCRUD.get_all(db, limit=10000, user_id=current_user.id)
    
    stats = {
        'total': len(all_alerts),
        'unacknowledged': len([a for a in all_alerts if not a.acknowledged]),
        'critical': len([a for a in all_alerts if a.severity == Severity.CRITICAL]),
        'high': len([a for a in all_alerts if a.severity == Severity.HIGH]),
        'medium': len([a for a in all_alerts if a.severity == Severity.MEDIUM]),
        'low': len([a for a in all_alerts if a.severity == Severity.LOW]),
        'info': len([a for a in all_alerts if a.severity == Severity.INFO]),
    }
    
    return AlertStats(**stats)


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get alert by ID."""
    alert = get_owned_alert(db, alert_id, current_user)
    
    return AlertResponse(
        id=alert.id,
        title=alert.title,
        message=alert.message,
        severity=alert.severity.value,
        category=alert.category,
        source=alert.source,
        acknowledged=alert.acknowledged,
        acknowledged_at=alert.acknowledged_at,
        email_sent=alert.email_sent,
        email_sent_at=alert.email_sent_at,
        extra_data=alert.extra_data,
        finding_id=alert.finding_id,
        scan_id=alert.scan_id,
        created_at=alert.created_at
    )


@router.post("/{alert_id}/acknowledge", response_model=AlertResponse)
async def acknowledge_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Acknowledge an alert."""
    get_owned_alert(db, alert_id, current_user)
    alert = AlertCRUD.acknowledge(db, alert_id, current_user.id)
    
    return AlertResponse(
        id=alert.id,
        title=alert.title,
        message=alert.message,
        severity=alert.severity.value,
        category=alert.category,
        source=alert.source,
        acknowledged=alert.acknowledged,
        acknowledged_at=alert.acknowledged_at,
        email_sent=alert.email_sent,
        email_sent_at=alert.email_sent_at,
        extra_data=alert.extra_data,
        finding_id=alert.finding_id,
        scan_id=alert.scan_id,
        created_at=alert.created_at
    )


@router.delete("/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete an alert."""
    get_owned_alert(db, alert_id, current_user)
    AlertCRUD.delete(db, alert_id)
    return None
