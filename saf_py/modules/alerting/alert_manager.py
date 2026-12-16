"""
Alert Manager Module for SAF-Py
===============================

Manages security alerts with severity levels and multiple output channels.
"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Callable
from pathlib import Path
from enum import Enum

from saf_py.core.base_module import BaseModule
from saf_py.config.settings import Settings

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False


class Severity(Enum):
    """Alert severity levels."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    WARNING = 3  # Alias for HIGH
    CRITICAL = 4


class Alert:
    """Represents a security alert."""
    
    def __init__(
        self,
        title: str,
        message: str,
        severity: str = 'INFO',
        source: str = 'system',
        category: str = 'general',
        metadata: Optional[Dict[str, Any]] = None
    ):
        """
        Create a new alert.
        
        Args:
            title: Alert title
            message: Alert message/description
            severity: Severity level
            source: Source module/component
            category: Alert category
            metadata: Additional metadata
        """
        self.id = f"ALERT-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
        self.title = title
        self.message = message
        self.severity = severity.upper()
        self.source = source
        self.category = category
        self.metadata = metadata or {}
        self.timestamp = datetime.now()
        self.acknowledged = False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert alert to dictionary."""
        return {
            'id': self.id,
            'title': self.title,
            'message': self.message,
            'severity': self.severity,
            'source': self.source,
            'category': self.category,
            'metadata': self.metadata,
            'timestamp': self.timestamp.isoformat(),
            'acknowledged': self.acknowledged
        }
    
    def __repr__(self) -> str:
        return f"Alert(id='{self.id}', severity='{self.severity}', title='{self.title}')"


class AlertManager(BaseModule):
    """
    Security alert management system.
    
    Handles alert generation, filtering, and output to multiple channels
    (console, file, callbacks).
    """
    
    # Color mapping for console output
    SEVERITY_COLORS = {
        'INFO': Fore.CYAN if COLORAMA_AVAILABLE else '',
        'LOW': Fore.GREEN if COLORAMA_AVAILABLE else '',
        'MEDIUM': Fore.YELLOW if COLORAMA_AVAILABLE else '',
        'HIGH': Fore.RED if COLORAMA_AVAILABLE else '',
        'WARNING': Fore.RED if COLORAMA_AVAILABLE else '',
        'CRITICAL': (Fore.RED + Style.BRIGHT) if COLORAMA_AVAILABLE else '',
    }
    RESET = Style.RESET_ALL if COLORAMA_AVAILABLE else ''
    
    # Severity symbols
    SEVERITY_SYMBOLS = {
        'INFO': 'ℹ',
        'LOW': '○',
        'MEDIUM': '◐',
        'HIGH': '●',
        'WARNING': '⚠',
        'CRITICAL': '🔴'
    }
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the alert manager.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('alert_manager', config)
        settings = Settings()
        
        self.console_output = self.config.get(
            'console_output',
            settings.get('alerting.console_output', True)
        )
        self.log_to_file = self.config.get(
            'log_to_file',
            settings.get('alerting.log_to_file', True)
        )
        self.alert_log_path = self.config.get(
            'alert_log_path',
            settings.get('alerting.alert_log_path', 'data/alerts.log')
        )
        
        self.alerts: List[Alert] = []
        self.callbacks: List[Callable[[Alert], None]] = []
        self.min_severity = Severity.INFO
    
    def run(self, **kwargs) -> Dict[str, Any]:
        """
        Run is not typically used for AlertManager.
        Returns current alert statistics.
        """
        return self.get_statistics()
    
    def create_alert(
        self,
        title: str,
        message: str,
        severity: str = 'INFO',
        source: str = 'system',
        category: str = 'general',
        metadata: Optional[Dict[str, Any]] = None
    ) -> Alert:
        """
        Create and process a new alert.
        
        Args:
            title: Alert title
            message: Alert message
            severity: Severity level
            source: Source module
            category: Alert category
            metadata: Additional metadata
            
        Returns:
            Created Alert object
        """
        alert = Alert(
            title=title,
            message=message,
            severity=severity,
            source=source,
            category=category,
            metadata=metadata
        )
        
        # Check severity threshold
        if self._should_process(alert):
            self._process_alert(alert)
        
        return alert
    
    def alert_from_finding(self, finding: Dict[str, Any], source: str = 'system') -> Alert:
        """
        Create an alert from a Finding dictionary.
        
        Args:
            finding: Finding dictionary
            source: Source module name
            
        Returns:
            Created Alert object
        """
        return self.create_alert(
            title=finding.get('title', 'Unknown Finding'),
            message=finding.get('description', ''),
            severity=finding.get('severity', 'INFO'),
            source=source,
            category=finding.get('category', 'general'),
            metadata=finding.get('metadata', {})
        )
    
    def _should_process(self, alert: Alert) -> bool:
        """Check if alert meets minimum severity threshold."""
        try:
            alert_sev = Severity[alert.severity].value
            min_sev = self.min_severity.value
            return alert_sev >= min_sev
        except KeyError:
            return True
    
    def _process_alert(self, alert: Alert) -> None:
        """Process an alert through all output channels."""
        self.alerts.append(alert)
        self.add_result(alert.to_dict())
        
        # Console output
        if self.console_output:
            self._output_console(alert)
        
        # File logging
        if self.log_to_file:
            self._output_file(alert)
        
        # Custom callbacks
        for callback in self.callbacks:
            try:
                callback(alert)
            except Exception as e:
                self.logger.error(f"Alert callback error: {e}")
    
    def _output_console(self, alert: Alert) -> None:
        """Output alert to console with colors."""
        color = self.SEVERITY_COLORS.get(alert.severity, '')
        symbol = self.SEVERITY_SYMBOLS.get(alert.severity, '•')
        
        print(f"\n{color}{'='*60}{self.RESET}")
        print(f"{color}{symbol} [{alert.severity}] {alert.title}{self.RESET}")
        print(f"{color}{'='*60}{self.RESET}")
        print(f"Time: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Source: {alert.source}")
        print(f"Category: {alert.category}")
        print(f"\n{alert.message}")
        
        if alert.metadata:
            print(f"\nDetails: {json.dumps(alert.metadata, indent=2)}")
        
        print(f"{color}{'='*60}{self.RESET}\n")
    
    def _output_file(self, alert: Alert) -> None:
        """Write alert to log file."""
        try:
            log_path = Path(self.alert_log_path)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(log_path, 'a', encoding='utf-8') as f:
                log_entry = {
                    **alert.to_dict(),
                    'logged_at': datetime.now().isoformat()
                }
                f.write(json.dumps(log_entry) + '\n')
                
        except Exception as e:
            self.logger.error(f"Could not write to alert log: {e}")
    
    def add_callback(self, callback: Callable[[Alert], None]) -> None:
        """
        Add a callback function for new alerts.
        
        Args:
            callback: Function that takes an Alert object
        """
        self.callbacks.append(callback)
    
    def set_min_severity(self, severity: str) -> None:
        """
        Set minimum severity threshold for processing.
        
        Args:
            severity: Minimum severity level
        """
        try:
            self.min_severity = Severity[severity.upper()]
            self.logger.info(f"Minimum severity set to {severity}")
        except KeyError:
            self.logger.warning(f"Invalid severity: {severity}")
    
    def get_alerts(
        self,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        source: Optional[str] = None,
        unacknowledged_only: bool = False
    ) -> List[Alert]:
        """
        Get filtered list of alerts.
        
        Args:
            severity: Filter by severity
            category: Filter by category
            source: Filter by source
            unacknowledged_only: Only return unacknowledged alerts
            
        Returns:
            Filtered list of alerts
        """
        filtered = self.alerts
        
        if severity:
            filtered = [a for a in filtered if a.severity == severity.upper()]
        
        if category:
            filtered = [a for a in filtered if a.category == category]
        
        if source:
            filtered = [a for a in filtered if a.source == source]
        
        if unacknowledged_only:
            filtered = [a for a in filtered if not a.acknowledged]
        
        return filtered
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """
        Acknowledge an alert.
        
        Args:
            alert_id: Alert ID to acknowledge
            
        Returns:
            True if alert was found and acknowledged
        """
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.acknowledged = True
                return True
        return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get alert statistics.
        
        Returns:
            Dictionary with alert statistics
        """
        severity_counts = {}
        category_counts = {}
        
        for alert in self.alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
            category_counts[alert.category] = category_counts.get(alert.category, 0) + 1
        
        return {
            'total_alerts': len(self.alerts),
            'unacknowledged': len([a for a in self.alerts if not a.acknowledged]),
            'severity_distribution': severity_counts,
            'category_distribution': category_counts,
            'critical_count': severity_counts.get('CRITICAL', 0),
            'high_count': severity_counts.get('HIGH', 0)
        }
    
    def clear_alerts(self) -> None:
        """Clear all alerts."""
        self.alerts = []
        self.clear_results()
