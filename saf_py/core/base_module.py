"""
Base Module for SAF-Py
======================

Abstract base class that all security modules should inherit from.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional
import json

from saf_py.core.logger import get_logger


class BaseModule(ABC):
    """
    Abstract base class for all SAF-Py modules.
    
    Provides common functionality for logging, results storage,
    and standardized interfaces.
    """
    
    def __init__(self, name: str, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the base module.
        
        Args:
            name: Module name for identification
            config: Optional configuration dictionary
        """
        self.name = name
        self.config = config or {}
        self.logger = get_logger(f'saf_py.{name}')
        self.results: List[Dict[str, Any]] = []
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None
        self._is_running = False
    
    @abstractmethod
    def run(self, *args, **kwargs) -> Dict[str, Any]:
        """
        Execute the module's main functionality.
        
        Returns:
            Dictionary containing results and metadata
        """
        pass
    
    def start(self) -> None:
        """Mark the module as started."""
        self.start_time = datetime.now()
        self._is_running = True
        self.results = []
        self.logger.info(f"Module '{self.name}' started")
    
    def stop(self) -> None:
        """Mark the module as stopped."""
        self.end_time = datetime.now()
        self._is_running = False
        duration = (self.end_time - self.start_time).total_seconds()
        self.logger.info(f"Module '{self.name}' completed in {duration:.2f}s")
    
    def add_result(self, result: Dict[str, Any]) -> None:
        """Add a result to the results list."""
        result['timestamp'] = datetime.now().isoformat()
        result['module'] = self.name
        self.results.append(result)
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get all stored results."""
        return self.results
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get a summary of the module's execution.
        
        Returns:
            Dictionary with execution summary
        """
        return {
            'module': self.name,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'end_time': self.end_time.isoformat() if self.end_time else None,
            'duration_seconds': (
                (self.end_time - self.start_time).total_seconds()
                if self.start_time and self.end_time else None
            ),
            'total_results': len(self.results),
            'is_running': self._is_running
        }
    
    def to_json(self) -> str:
        """Convert results to JSON string."""
        return json.dumps({
            'summary': self.get_summary(),
            'results': self.results
        }, indent=2, default=str)
    
    def clear_results(self) -> None:
        """Clear all stored results."""
        self.results = []
        self.logger.debug("Results cleared")


class Finding:
    """Represents a security finding."""
    
    SEVERITY_LEVELS = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    
    def __init__(
        self,
        title: str,
        description: str,
        severity: str = 'INFO',
        category: str = 'general',
        evidence: Optional[str] = None,
        recommendation: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        """
        Create a new security finding.
        
        Args:
            title: Short title of the finding
            description: Detailed description
            severity: Severity level (INFO, LOW, MEDIUM, HIGH, CRITICAL)
            category: Category of the finding
            evidence: Evidence supporting the finding
            recommendation: Suggested remediation
            metadata: Additional metadata
        """
        self.title = title
        self.description = description
        self.severity = severity.upper() if severity.upper() in self.SEVERITY_LEVELS else 'INFO'
        self.category = category
        self.evidence = evidence
        self.recommendation = recommendation
        self.metadata = metadata or {}
        self.timestamp = datetime.now()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'category': self.category,
            'evidence': self.evidence,
            'recommendation': self.recommendation,
            'metadata': self.metadata,
            'timestamp': self.timestamp.isoformat()
        }
    
    def __repr__(self) -> str:
        return f"Finding(title='{self.title}', severity='{self.severity}')"
