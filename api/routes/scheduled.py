"""
Scheduled Scan Routes for SAF-Py API
====================================

CRUD endpoints for scheduled/recurring scans.
"""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from saf_py.database.connection import get_db
from saf_py.database.crud import ScheduledScanCRUD
from saf_py.database.models import User, ScanType
from api.routes.auth import get_current_user
from api.routes.scans import validate_target
from saf_py.database.connection import SessionLocal
from saf_py.scheduler import build_trigger, sync_scheduled_scan, unschedule_scan


router = APIRouter()


# ============== Schemas ==============

class ScheduledScanCreate(BaseModel):
    name: str
    scan_type: str
    target: str
    cron_expression: str  # e.g., "0 0 * * *" for daily at midnight
    config: Optional[dict] = None


class ScheduledScanUpdate(BaseModel):
    name: Optional[str] = None
    target: Optional[str] = None
    cron_expression: Optional[str] = None
    config: Optional[dict] = None
    is_active: Optional[bool] = None


class ScheduledScanResponse(BaseModel):
    id: int
    name: str
    scan_type: str
    target: str
    cron_expression: str
    config: Optional[dict]
    is_active: bool
    last_run_at: Optional[datetime]
    next_run_at: Optional[datetime]
    run_count: int
    created_at: datetime
    updated_at: datetime
    
    class Config:
        from_attributes = True


# ============== Helpers ==============

def check_cron(expression: str) -> None:
    """Reject malformed or out-of-range cron expressions with HTTP 400."""
    try:
        build_trigger(expression)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid cron expression: {e}")


def get_owned_schedule(db: Session, scheduled_id: int, user: User):
    """Return the scheduled scan if it exists and belongs to user (or user is admin)."""
    scheduled = ScheduledScanCRUD.get_by_id(db, scheduled_id)
    if not scheduled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled scan not found"
        )
    if scheduled.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
    return scheduled


# ============== Routes ==============

@router.post("/", response_model=ScheduledScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scheduled_scan(
    scan_data: ScheduledScanCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new scheduled scan."""
    try:
        scan_type = ScanType[scan_data.scan_type.upper()]
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan type: {scan_data.scan_type}"
        )
    
    check_cron(scan_data.cron_expression)
    
    target = validate_target(scan_type, scan_data.target, scan_data.config)
    
    scheduled = ScheduledScanCRUD.create(
        db,
        name=scan_data.name,
        scan_type=scan_type,
        target=target,
        cron_expression=scan_data.cron_expression,
        user_id=current_user.id,
        config=scan_data.config
    )
    sync_scheduled_scan(scheduled, SessionLocal)
    
    return ScheduledScanResponse(
        id=scheduled.id,
        name=scheduled.name,
        scan_type=scheduled.scan_type.value,
        target=scheduled.target,
        cron_expression=scheduled.cron_expression,
        config=scheduled.config,
        is_active=scheduled.is_active,
        last_run_at=scheduled.last_run_at,
        next_run_at=scheduled.next_run_at,
        run_count=scheduled.run_count,
        created_at=scheduled.created_at,
        updated_at=scheduled.updated_at
    )


@router.get("/", response_model=List[ScheduledScanResponse])
async def list_scheduled_scans(
    skip: int = 0,
    limit: int = 50,
    active_only: bool = False,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List scheduled scans."""
    scheduled_scans = ScheduledScanCRUD.get_all(
        db, skip, limit, user_id=current_user.id, active_only=active_only
    )
    
    return [
        ScheduledScanResponse(
            id=s.id,
            name=s.name,
            scan_type=s.scan_type.value,
            target=s.target,
            cron_expression=s.cron_expression,
            config=s.config,
            is_active=s.is_active,
            last_run_at=s.last_run_at,
            next_run_at=s.next_run_at,
            run_count=s.run_count,
            created_at=s.created_at,
            updated_at=s.updated_at
        )
        for s in scheduled_scans
    ]


@router.get("/{scheduled_id}", response_model=ScheduledScanResponse)
async def get_scheduled_scan(
    scheduled_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get scheduled scan by ID."""
    scheduled = get_owned_schedule(db, scheduled_id, current_user)
    
    return ScheduledScanResponse(
        id=scheduled.id,
        name=scheduled.name,
        scan_type=scheduled.scan_type.value,
        target=scheduled.target,
        cron_expression=scheduled.cron_expression,
        config=scheduled.config,
        is_active=scheduled.is_active,
        last_run_at=scheduled.last_run_at,
        next_run_at=scheduled.next_run_at,
        run_count=scheduled.run_count,
        created_at=scheduled.created_at,
        updated_at=scheduled.updated_at
    )


@router.put("/{scheduled_id}", response_model=ScheduledScanResponse)
async def update_scheduled_scan(
    scheduled_id: int,
    update_data: ScheduledScanUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update a scheduled scan."""
    scheduled = get_owned_schedule(db, scheduled_id, current_user)
    
    update_dict = update_data.model_dump(exclude_unset=True)
    
    if 'cron_expression' in update_dict:
        check_cron(update_dict['cron_expression'])
    
    if 'target' in update_dict or 'config' in update_dict:
        config = update_dict.get('config', scheduled.config)
        update_dict['target'] = validate_target(
            scheduled.scan_type, update_dict.get('target', scheduled.target), config
        )
    
    if update_dict:
        scheduled = ScheduledScanCRUD.update(db, scheduled_id, **update_dict)
        sync_scheduled_scan(scheduled, SessionLocal)
    
    return ScheduledScanResponse(
        id=scheduled.id,
        name=scheduled.name,
        scan_type=scheduled.scan_type.value,
        target=scheduled.target,
        cron_expression=scheduled.cron_expression,
        config=scheduled.config,
        is_active=scheduled.is_active,
        last_run_at=scheduled.last_run_at,
        next_run_at=scheduled.next_run_at,
        run_count=scheduled.run_count,
        created_at=scheduled.created_at,
        updated_at=scheduled.updated_at
    )


@router.post("/{scheduled_id}/toggle", response_model=ScheduledScanResponse)
async def toggle_scheduled_scan(
    scheduled_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Toggle scheduled scan active status."""
    get_owned_schedule(db, scheduled_id, current_user)
    scheduled = ScheduledScanCRUD.toggle_active(db, scheduled_id)
    sync_scheduled_scan(scheduled, SessionLocal)
    
    return ScheduledScanResponse(
        id=scheduled.id,
        name=scheduled.name,
        scan_type=scheduled.scan_type.value,
        target=scheduled.target,
        cron_expression=scheduled.cron_expression,
        config=scheduled.config,
        is_active=scheduled.is_active,
        last_run_at=scheduled.last_run_at,
        next_run_at=scheduled.next_run_at,
        run_count=scheduled.run_count,
        created_at=scheduled.created_at,
        updated_at=scheduled.updated_at
    )


@router.delete("/{scheduled_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scheduled_scan(
    scheduled_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a scheduled scan."""
    get_owned_schedule(db, scheduled_id, current_user)
    ScheduledScanCRUD.delete(db, scheduled_id)
    unschedule_scan(scheduled_id)
    return None
