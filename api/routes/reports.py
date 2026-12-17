"""
Report Routes for SAF-Py API
============================

Report generation and download endpoints.
"""

from datetime import datetime, timezone
from typing import List, Optional
from pathlib import Path
import json

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from saf_py.database.connection import get_db
from saf_py.database.crud import ScanCRUD, FindingCRUD
from saf_py.database.models import User
from saf_py.modules.reporting import ReportGenerator
from saf_py.utils.helpers import ensure_directory
from api.routes.auth import get_current_user


router = APIRouter()

# Reports directory
REPORTS_DIR = Path("data/reports")
REPORT_FORMATS = ('html', 'json', 'csv')
MEDIA_TYPES = {'html': 'text/html', 'json': 'application/json', 'csv': 'text/csv'}


def scan_report_files(scan, fmt: Optional[str] = None) -> List[Path]:
    """
    Report files that belong to this scan.

    Files are named scan_<id>_<time>.<ext>. Scan ids can be reused (after a
    database reset, or when the newest scan is deleted), so files written
    before this scan existed belong to an earlier scan and are ignored.
    """
    created = scan.created_at.replace(tzinfo=timezone.utc).timestamp()  # stored as naive UTC
    return [
        path
        for ext in ([fmt] if fmt else REPORT_FORMATS)
        for path in REPORTS_DIR.glob(f"scan_{scan.id}_*.{ext}")
        if path.stat().st_mtime >= created
    ]


def delete_scan_reports(scan) -> None:
    """Remove every report file of a scan (used when the scan is deleted)."""
    for path in scan_report_files(scan):
        path.unlink(missing_ok=True)


# ============== Schemas ==============

class ReportRequest(BaseModel):
    scan_id: int
    format: str = "html"  # html, json, pdf, csv
    title: Optional[str] = None


class ReportResponse(BaseModel):
    id: int
    scan_id: int
    format: str
    file_path: str
    created_at: datetime


# ============== Routes ==============

@router.post("/generate")
async def generate_report(
    request: ReportRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Generate a report for a scan."""
    # Get scan
    scan = ScanCRUD.get_by_id(db, request.scan_id)
    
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
    
    # Get findings
    findings = FindingCRUD.get_by_scan(db, request.scan_id)
    findings_data = [
        {
            'title': f.title,
            'description': f.description,
            'severity': f.severity.value.upper(),
            'category': f.category,
            'evidence': f.evidence,
            'recommendation': f.recommendation,
            'cve_id': f.cve_id,
            'cvss_score': f.cvss_score,
            'target': f.target,
            'port': f.port,
            'service': f.service
        }
        for f in findings
    ]
    
    # Ensure reports directory exists
    ensure_directory(str(REPORTS_DIR))
    
    # Generate report
    report_name = f"scan_{scan.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    output_path = REPORTS_DIR / report_name
    
    title = request.title or f"Security Scan Report - {scan.name}"
    
    if request.format in ['html', 'json']:
        generator = ReportGenerator({'formats': [request.format]})
        result = generator.run(
            findings=findings_data,
            output_path=str(output_path),
            title=title,
            target=scan.target
        )
        
        return {
            "message": "Report generated successfully",
            "files": result.get('generated_files', []),
            "scan_id": scan.id,
            "format": request.format
        }
    
    elif request.format == 'csv':
        # Generate CSV
        csv_path = str(output_path) + '.csv'
        
        import csv
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'title', 'severity', 'category', 'description', 
                'evidence', 'recommendation', 'target', 'port', 'service'
            ])
            writer.writeheader()
            for finding in findings_data:
                writer.writerow({
                    'title': finding.get('title', ''),
                    'severity': finding.get('severity', ''),
                    'category': finding.get('category', ''),
                    'description': finding.get('description', ''),
                    'evidence': finding.get('evidence', ''),
                    'recommendation': finding.get('recommendation', ''),
                    'target': finding.get('target', ''),
                    'port': finding.get('port', ''),
                    'service': finding.get('service', '')
                })
        
        return {
            "message": "CSV report generated successfully",
            "files": [csv_path],
            "scan_id": scan.id,
            "format": "csv"
        }
    
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format: {request.format}"
        )


@router.get("/download/{scan_id}/{format}")
async def download_report(
    scan_id: int,
    format: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Download a generated report."""
    # Verify access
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
    
    if format not in REPORT_FORMATS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format: {format}"
        )
    
    report_files = scan_report_files(scan, format)
    
    if not report_files:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found. Generate it first."
        )
    
    # Get the latest one
    latest_report = max(report_files, key=lambda p: p.stat().st_mtime)
    
    return FileResponse(
        path=str(latest_report),
        media_type=MEDIA_TYPES[format],
        filename=latest_report.name
    )


@router.get("/list/{scan_id}")
async def list_reports(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List available reports for a scan."""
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
    
    # Find all report files for this scan
    reports = [
        {
            'filename': report_file.name,
            'format': report_file.suffix.lstrip('.'),
            'size': report_file.stat().st_size,
            'created_at': datetime.fromtimestamp(report_file.stat().st_mtime).isoformat()
        }
        for report_file in scan_report_files(scan)
    ]
    
    return {"scan_id": scan_id, "reports": reports}
