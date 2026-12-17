"""
Task Scheduler for SAF-Py
=========================

APScheduler-based scheduling for automated scans.
"""

import os
from datetime import datetime, timezone
from typing import Optional, Callable
import asyncio

from saf_py.core.logger import get_logger

try:
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.jobstores.memory import MemoryJobStore
    APSCHEDULER_AVAILABLE = True
except ImportError:
    APSCHEDULER_AVAILABLE = False

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


logger = get_logger('saf_py.scheduler')


def build_trigger(cron_expression: str) -> 'CronTrigger':
    """
    Build a cron trigger from 'minute hour day month weekday'.

    Raises:
        ValueError: if the expression is malformed or out of range
    """
    parts = cron_expression.split()
    if len(parts) != 5:
        raise ValueError("Invalid cron expression. Expected 5 parts: minute hour day month weekday")
    minute, hour, day, month, weekday = parts
    if not APSCHEDULER_AVAILABLE:
        return None
    return CronTrigger(minute=minute, hour=hour, day=day, month=month, day_of_week=weekday)


class ScanScheduler:
    """
    Scheduler for automated security scans.
    
    Uses APScheduler for cron-based scheduling.
    """
    
    def __init__(self):
        """Initialize the scheduler."""
        self._scheduler: Optional[AsyncIOScheduler] = None
        self._is_running = False
        
        if APSCHEDULER_AVAILABLE:
            self._scheduler = AsyncIOScheduler(
                jobstores={'default': MemoryJobStore()},
                job_defaults={
                    'coalesce': True,
                    'max_instances': 1
                }
            )
        else:
            logger.warning("APScheduler not available, scheduling disabled")
    
    @property
    def is_available(self) -> bool:
        """Check if scheduler is available."""
        return APSCHEDULER_AVAILABLE
    
    @property
    def is_running(self) -> bool:
        """Check if scheduler is running."""
        return self._is_running
    
    def start(self) -> bool:
        """
        Start the scheduler.
        
        Returns:
            True if started successfully
        """
        if not self._scheduler:
            return False
        
        if not self._is_running:
            try:
                self._scheduler.start()
                self._is_running = True
                logger.info("Scheduler started")
                return True
            except Exception as e:
                logger.error(f"Failed to start scheduler: {e}")
                return False
        
        return True
    
    def stop(self) -> None:
        """Stop the scheduler."""
        if self._scheduler and self._is_running:
            self._scheduler.shutdown()
            self._is_running = False
            logger.info("Scheduler stopped")
    
    def add_scan_job(
        self,
        job_id: str,
        cron_expression: str,
        scan_func: Callable,
        scan_kwargs: dict
    ) -> bool:
        """
        Add a scheduled scan job.
        
        Args:
            job_id: Unique job identifier
            cron_expression: Cron expression (minute hour day month weekday)
            scan_func: Function to execute
            scan_kwargs: Keyword arguments for the function
            
        Returns:
            True if job added successfully
        """
        if not self._scheduler:
            return False
        
        try:
            trigger = build_trigger(cron_expression)
            
            self._scheduler.add_job(
                scan_func,
                trigger=trigger,
                id=job_id,
                kwargs=scan_kwargs,
                replace_existing=True,
                name=f"Scheduled Scan: {job_id}"
            )
            
            logger.info(f"Added scheduled job: {job_id} with cron '{cron_expression}'")
            return True
            
        except Exception as e:
            logger.error(f"Failed to add job {job_id}: {e}")
            return False
    
    def remove_job(self, job_id: str) -> bool:
        """
        Remove a scheduled job.
        
        Args:
            job_id: Job identifier
            
        Returns:
            True if removed successfully
        """
        if not self._scheduler:
            return False
        
        try:
            self._scheduler.remove_job(job_id)
            logger.info(f"Removed scheduled job: {job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to remove job {job_id}: {e}")
            return False
    
    def pause_job(self, job_id: str) -> bool:
        """Pause a scheduled job."""
        if not self._scheduler:
            return False
        
        try:
            self._scheduler.pause_job(job_id)
            logger.info(f"Paused job: {job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to pause job {job_id}: {e}")
            return False
    
    def resume_job(self, job_id: str) -> bool:
        """Resume a paused job."""
        if not self._scheduler:
            return False
        
        try:
            self._scheduler.resume_job(job_id)
            logger.info(f"Resumed job: {job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to resume job {job_id}: {e}")
            return False
    
    def get_jobs(self) -> list:
        """Get all scheduled jobs."""
        if not self._scheduler:
            return []
        
        # Jobs added before start() are pending and have no next_run_time yet
        return [
            {
                'id': job.id,
                'name': job.name,
                'next_run': next_run.isoformat() if next_run else None,
                'is_paused': next_run is None
            }
            for job in self._scheduler.get_jobs()
            for next_run in [getattr(job, 'next_run_time', None)]
        ]
    
    def has_job(self, job_id: str) -> bool:
        """Check whether a job is registered (running or waiting for start)."""
        return bool(self._scheduler and self._scheduler.get_job(job_id))
    
    def get_job_next_run(self, job_id: str) -> Optional[datetime]:
        """Get next run time for a job."""
        if not self._scheduler:
            return None
        
        job = self._scheduler.get_job(job_id)
        return getattr(job, 'next_run_time', None) if job else None


# Global scheduler instance
scheduler = ScanScheduler()


async def run_scheduled_scan(
    scheduled_scan_id: int,
    db_session_factory
):
    """
    Execute a scheduled scan.
    
    Args:
        scheduled_scan_id: ID of the scheduled scan
        db_session_factory: SQLAlchemy session factory
    """
    from saf_py.database.crud import ScheduledScanCRUD, ScanCRUD
    from saf_py.database.models import ScanStatus
    
    db = db_session_factory()
    
    try:
        # Get scheduled scan config
        scheduled = ScheduledScanCRUD.get_by_id(db, scheduled_scan_id)
        if not scheduled or not scheduled.is_active:
            return
        
        logger.info(f"Starting scheduled scan: {scheduled.name}")
        
        # Create a new scan
        scan = ScanCRUD.create(
            db,
            name=f"{scheduled.name} ({datetime.now().strftime('%Y-%m-%d %H:%M')})",
            scan_type=scheduled.scan_type,
            target=scheduled.target,
            user_id=scheduled.user_id,
            config=scheduled.config,
            scheduled_scan_id=scheduled.id
        )
        
        # Update scheduled scan last run
        next_run = scheduler.get_job_next_run(f"scheduled_{scheduled_scan_id}")
        if next_run is not None and next_run.tzinfo is not None:
            # DB timestamps are naive UTC (see datetime.utcnow in models)
            next_run = next_run.astimezone(timezone.utc).replace(tzinfo=None)
        ScheduledScanCRUD.update_last_run(db, scheduled_scan_id, next_run)
        
        # Execute the scan (import here to avoid circular imports)
        from api.routes.scans import execute_scan
        # execute_scan blocks (sockets, pandas): keep it off the event loop
        await asyncio.to_thread(execute_scan, scan.id, db_session_factory)
        
        logger.info(f"Completed scheduled scan: {scheduled.name}")
        
    except Exception as e:
        logger.error(f"Scheduled scan {scheduled_scan_id} failed: {e}")
    finally:
        db.close()


def sync_scheduled_scan(scheduled, db_session_factory) -> None:
    """Make the scheduler match a ScheduledScan row (add/replace if active, else remove)."""
    job_id = f"scheduled_{scheduled.id}"
    if scheduled.is_active:
        scheduler.add_scan_job(
            job_id=job_id,
            cron_expression=scheduled.cron_expression,
            scan_func=run_scheduled_scan,
            scan_kwargs={'scheduled_scan_id': scheduled.id,
                         'db_session_factory': db_session_factory}
        )
    else:
        unschedule_scan(scheduled.id)


def unschedule_scan(scheduled_id: int) -> None:
    """Remove the job for a scheduled scan if it exists."""
    job_id = f"scheduled_{scheduled_id}"
    if scheduler.has_job(job_id):
        scheduler.remove_job(job_id)


def load_scheduled_scans(db_session_factory):
    """
    Load all active scheduled scans into the scheduler.
    
    Args:
        db_session_factory: SQLAlchemy session factory
    """
    if not scheduler.is_available:
        return
    
    from saf_py.database.crud import ScheduledScanCRUD
    
    db = db_session_factory()
    try:
        active_scans = ScheduledScanCRUD.get_active(db)
        
        for scheduled in active_scans:
            scheduler.add_scan_job(
                job_id=f"scheduled_{scheduled.id}",
                cron_expression=scheduled.cron_expression,
                scan_func=run_scheduled_scan,
                scan_kwargs={
                    'scheduled_scan_id': scheduled.id,
                    'db_session_factory': db_session_factory
                }
            )
        
        logger.info(f"Loaded {len(active_scans)} scheduled scans")
        
    finally:
        db.close()
