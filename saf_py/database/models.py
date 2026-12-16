"""
Database Models for SAF-Py
==========================

SQLAlchemy ORM models for scans, findings, alerts, and users.
"""

from datetime import datetime
from typing import Optional, List
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, Boolean, 
    ForeignKey, JSON, Float, Enum as SQLEnum, Index
)
from sqlalchemy.orm import relationship, declarative_base
import enum


Base = declarative_base()


class ScanStatus(enum.Enum):
    """Scan status enumeration."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(enum.Enum):
    """Scan type enumeration."""
    PORT_SCAN = "port_scan"
    VULNERABILITY_SCAN = "vulnerability_scan"
    LOG_ANALYSIS = "log_analysis"
    NETWORK_MONITOR = "network_monitor"
    FULL_SCAN = "full_scan"


class Severity(enum.Enum):
    """Severity levels."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class User(Base):
    """User model for authentication."""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    username = Column(String(100), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255))
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    scans = relationship("Scan", back_populates="user")
    
    def __repr__(self):
        return f"<User(id={self.id}, username='{self.username}')>"


class Scan(Base):
    """Scan model for storing scan jobs and results."""
    __tablename__ = "scans"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    scan_type = Column(SQLEnum(ScanType), nullable=False)
    status = Column(SQLEnum(ScanStatus), default=ScanStatus.PENDING)
    target = Column(String(500))  # IP, hostname, or file path
    config = Column(JSON)  # Scan configuration
    
    # Results summary
    total_findings = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    info_count = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    
    # Foreign keys
    user_id = Column(Integer, ForeignKey("users.id"))
    scheduled_scan_id = Column(Integer, ForeignKey("scheduled_scans.id"), nullable=True)
    
    # Relationships
    user = relationship("User", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    scheduled_scan = relationship("ScheduledScan", back_populates="scans")
    
    # Indexes
    __table_args__ = (
        Index('ix_scans_status_created', 'status', 'created_at'),
    )
    
    def __repr__(self):
        return f"<Scan(id={self.id}, name='{self.name}', status='{self.status}')>"


class Finding(Base):
    """Finding model for storing individual security findings."""
    __tablename__ = "findings"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(SQLEnum(Severity), default=Severity.INFO)
    category = Column(String(100))
    
    # Evidence and context
    evidence = Column(Text)
    recommendation = Column(Text)
    extra_data = Column(JSON)
    
    # CVE information (if applicable)
    cve_id = Column(String(50))
    cvss_score = Column(Float)
    
    # Location info
    target = Column(String(500))
    port = Column(Integer)
    service = Column(String(100))
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Foreign keys
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    
    # Relationships
    scan = relationship("Scan", back_populates="findings")
    
    # Indexes
    __table_args__ = (
        Index('ix_findings_severity', 'severity'),
        Index('ix_findings_category', 'category'),
    )
    
    def __repr__(self):
        return f"<Finding(id={self.id}, title='{self.title}', severity='{self.severity}')>"


class Alert(Base):
    """Alert model for storing security alerts."""
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(SQLEnum(Severity), default=Severity.INFO)
    category = Column(String(100))
    source = Column(String(100))
    
    # Status
    acknowledged = Column(Boolean, default=False)
    acknowledged_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    acknowledged_at = Column(DateTime)
    
    # Email notification
    email_sent = Column(Boolean, default=False)
    email_sent_at = Column(DateTime)
    
    # Metadata
    extra_data = Column(JSON)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Foreign keys
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)  # owner
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=True)
    
    # Indexes
    __table_args__ = (
        Index('ix_alerts_severity_ack', 'severity', 'acknowledged'),
        Index('ix_alerts_created', 'created_at'),
    )
    
    def __repr__(self):
        return f"<Alert(id={self.id}, title='{self.title}', severity='{self.severity}')>"


class ScheduledScan(Base):
    """Scheduled scan model for automated scanning."""
    __tablename__ = "scheduled_scans"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    scan_type = Column(SQLEnum(ScanType), nullable=False)
    target = Column(String(500), nullable=False)
    config = Column(JSON)
    
    # Schedule configuration (cron-like)
    cron_expression = Column(String(100))  # e.g., "0 0 * * *" for daily at midnight
    is_active = Column(Boolean, default=True)
    
    # Execution tracking
    last_run_at = Column(DateTime)
    next_run_at = Column(DateTime)
    run_count = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Foreign keys
    user_id = Column(Integer, ForeignKey("users.id"))
    
    # Relationships
    scans = relationship("Scan", back_populates="scheduled_scan")
    
    def __repr__(self):
        return f"<ScheduledScan(id={self.id}, name='{self.name}', cron='{self.cron_expression}')>"


class ScanReport(Base):
    """Generated report model."""
    __tablename__ = "scan_reports"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    format = Column(String(20), nullable=False)  # json, html, pdf, csv
    file_path = Column(String(500))
    file_size = Column(Integer)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Foreign keys
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    
    def __repr__(self):
        return f"<ScanReport(id={self.id}, name='{self.name}', format='{self.format}')>"
