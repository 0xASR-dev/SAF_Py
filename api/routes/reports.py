"""
Report Routes for SAF-Py API
============================

Report generation and download endpoints.
"""

from datetime import datetime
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
    
    # Find the report file
    pattern = f"scan_{scan_id}_*.{format}"
    report_files = list(REPORTS_DIR.glob(pattern))
    
    if not report_files:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found. Generate it first."
        )
    
    # Get the latest one
    latest_report = max(report_files, key=lambda p: p.stat().st_mtime)
    
    media_type = {
        'html': 'text/html',
        'json': 'application/json',
        'csv': 'text/csv',
        'pdf': 'application/pdf'
    }.get(format, 'application/octet-stream')
    
    return FileResponse(
        path=str(latest_report),
        media_type=media_type,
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
    reports = []
    for ext in ['html', 'json', 'csv', 'pdf']:
        pattern = f"scan_{scan_id}_*.{ext}"
        for report_file in REPORTS_DIR.glob(pattern):
            reports.append({
                'filename': report_file.name,
                'format': ext,
                'size': report_file.stat().st_size,
                'created_at': datetime.fromtimestamp(report_file.stat().st_mtime).isoformat()
            })
    
    return {"scan_id": scan_id, "reports": reports}
