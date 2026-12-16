"""
Email Alert Sender for SAF-Py
=============================

SMTP-based email notifications for security alerts.
"""

import os
import asyncio
from datetime import datetime
from typing import Optional, List
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from saf_py.core.logger import get_logger

try:
    import aiosmtplib
    AIOSMTP_AVAILABLE = True
except ImportError:
    AIOSMTP_AVAILABLE = False

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


logger = get_logger('saf_py.email')


class EmailSender:
    """
    Email sender for security alerts.
    
    Supports async SMTP with TLS/SSL.
    """
    
    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        from_email: Optional[str] = None,
        use_tls: bool = True
    ):
        """
        Initialize email sender.
        
        Args:
            host: SMTP host
            port: SMTP port
            username: SMTP username
            password: SMTP password
            from_email: From email address
            use_tls: Use TLS/STARTTLS
        """
        self.host = host or os.getenv('SMTP_HOST', 'smtp.gmail.com')
        self.port = port or int(os.getenv('SMTP_PORT', '587'))
        self.username = username or os.getenv('SMTP_USER', '')
        self.password = password or os.getenv('SMTP_PASSWORD', '')
        self.from_email = from_email or os.getenv('SMTP_FROM', self.username)
        self.use_tls = use_tls
        
        self._is_configured = bool(self.username and self.password)
    
    @property
    def is_configured(self) -> bool:
        """Check if email is configured."""
        return self._is_configured
    
    async def send_alert_email(
        self,
        to_email: str,
        alert_title: str,
        alert_message: str,
        severity: str,
        metadata: Optional[dict] = None
    ) -> bool:
        """
        Send an alert email.
        
        Args:
            to_email: Recipient email address
            alert_title: Alert title
            alert_message: Alert message body
            severity: Alert severity level
            metadata: Additional metadata to include
            
        Returns:
            True if sent successfully
        """
        if not AIOSMTP_AVAILABLE:
            logger.warning("aiosmtplib not available, cannot send email")
            return False
        
        if not self.is_configured:
            logger.warning("Email not configured, skipping send")
            return False
        
        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"[{severity}] SAF-Py Alert: {alert_title}"
            msg['From'] = self.from_email
            msg['To'] = to_email
            
            # Plain text version
            text_content = f"""
SAF-Py Security Alert
=====================

Severity: {severity}
Title: {alert_title}
Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Message:
{alert_message}

"""
            if metadata:
                text_content += f"\nAdditional Details:\n{str(metadata)}"
            
            # HTML version
            html_content = self._create_html_email(
                alert_title, alert_message, severity, metadata
            )
            
            msg.attach(MIMEText(text_content, 'plain'))
            msg.attach(MIMEText(html_content, 'html'))
            
            # Send email
            await aiosmtplib.send(
                msg,
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                start_tls=self.use_tls
            )
            
            logger.info(f"Alert email sent to {to_email}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False
    
    def _create_html_email(
        self,
        title: str,
        message: str,
        severity: str,
        metadata: Optional[dict]
    ) -> str:
        """Create HTML email content."""
        severity_colors = {
            'CRITICAL': '#dc2626',
            'HIGH': '#ef4444',
            'MEDIUM': '#eab308',
            'LOW': '#22c55e',
            'INFO': '#3b82f6'
        }
        color = severity_colors.get(severity.upper(), '#6b7280')
        
        metadata_html = ""
        if metadata:
            metadata_html = "<h3>Additional Details</h3><pre>" + str(metadata) + "</pre>"
        
        return f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; background: #1e293b; color: #f1f5f9; padding: 20px; }}
        .container {{ max-width: 600px; margin: 0 auto; background: #334155; padding: 30px; border-radius: 10px; }}
        h1 {{ color: #f1f5f9; border-bottom: 2px solid {color}; padding-bottom: 10px; }}
        .severity {{ display: inline-block; background: {color}; color: white; padding: 5px 15px; border-radius: 20px; font-weight: bold; }}
        .message {{ background: #1e293b; padding: 15px; border-radius: 5px; margin: 15px 0; }}
        .footer {{ color: #94a3b8; font-size: 12px; margin-top: 20px; }}
        pre {{ background: #1e293b; padding: 10px; border-radius: 5px; overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ SAF-Py Security Alert</h1>
        <p><span class="severity">{severity}</span></p>
        <h2>{title}</h2>
        <div class="message">
            <p>{message}</p>
        </div>
        {metadata_html}
        <div class="footer">
            <p>Generated by SAF-Py Security Automation Framework</p>
            <p>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>
"""
    
    async def send_report_email(
        self,
        to_email: str,
        scan_name: str,
        total_findings: int,
        severity_counts: dict,
        risk_score: float,
        report_url: Optional[str] = None
    ) -> bool:
        """
        Send scan completion report email.
        
        Args:
            to_email: Recipient email
            scan_name: Name of the scan
            total_findings: Total findings count
            severity_counts: Dict of severity counts
            risk_score: Overall risk score
            report_url: Optional URL to view full report
            
        Returns:
            True if sent successfully
        """
        if not AIOSMTP_AVAILABLE or not self.is_configured:
            return False
        
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"SAF-Py Scan Complete: {scan_name} (Risk Score: {risk_score:.1f}/10)"
            msg['From'] = self.from_email
            msg['To'] = to_email
            
            text_content = f"""
SAF-Py Scan Report
==================

Scan: {scan_name}
Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Risk Score: {risk_score:.1f}/10

Findings Summary:
- Critical: {severity_counts.get('CRITICAL', 0)}
- High: {severity_counts.get('HIGH', 0)}
- Medium: {severity_counts.get('MEDIUM', 0)}
- Low: {severity_counts.get('LOW', 0)}
- Info: {severity_counts.get('INFO', 0)}

Total Findings: {total_findings}
"""
            if report_url:
                text_content += f"\nView Full Report: {report_url}"
            
            msg.attach(MIMEText(text_content, 'plain'))
            
            await aiosmtplib.send(
                msg,
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                start_tls=self.use_tls
            )
            
            logger.info(f"Report email sent to {to_email}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send report email: {e}")
            return False


# Global email sender instance
email_sender = EmailSender()


async def send_alert_notification(
    alert_title: str,
    alert_message: str,
    severity: str,
    to_email: Optional[str] = None
) -> bool:
    """
    Convenience function to send alert notification.
    
    Args:
        alert_title: Alert title
        alert_message: Alert message
        severity: Alert severity
        to_email: Recipient (uses ALERT_EMAIL_TO env var if not provided)
        
    Returns:
        True if sent successfully
    """
    recipient = to_email or os.getenv('ALERT_EMAIL_TO')
    
    if not recipient:
        logger.warning("No email recipient configured")
        return False
    
    return await email_sender.send_alert_email(
        to_email=recipient,
        alert_title=alert_title,
        alert_message=alert_message,
        severity=severity
    )
