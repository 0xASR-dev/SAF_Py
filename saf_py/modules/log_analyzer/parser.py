"""
Log Parser Module for SAF-Py
============================

Parses various log formats into structured data for analysis.
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Generator
from pathlib import Path
import pandas as pd

from saf_py.core.base_module import BaseModule
from saf_py.config.settings import Settings


# Log format patterns
LOG_PATTERNS = {
    'auth': {
        'pattern': r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.+)$',
        'fields': ['timestamp', 'hostname', 'service', 'message']
    },
    'syslog': {
        'pattern': r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.+)$',
        'fields': ['timestamp', 'hostname', 'service', 'message']
    },
    'apache': {
        'pattern': r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+|-)\s*(.*)$',
        'fields': ['ip', 'timestamp', 'method', 'path', 'status', 'size', 'extra']
    },
    'nginx': {
        'pattern': r'^(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"',
        'fields': ['ip', 'timestamp', 'method', 'path', 'status', 'size', 'referrer', 'user_agent']
    },
    'generic': {
        'pattern': r'^(.+)$',
        'fields': ['raw']
    }
}


class LogParser(BaseModule):
    """
    Parser for various log formats.
    
    Supports auth/syslog, Apache, Nginx, and generic formats.
    Converts logs to structured pandas DataFrames for analysis.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the log parser.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('log_parser', config)
        settings = Settings()
        self.supported_formats = self.config.get(
            'supported_formats',
            settings.get('log_analyzer.supported_formats', ['auth', 'syslog', 'apache', 'nginx'])
        )
        self.max_lines = self.config.get(
            'max_lines',
            settings.get('log_analyzer.max_lines', 100000)
        )
    
    def run(
        self,
        log_path: str,
        log_format: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Parse a log file.
        
        Args:
            log_path: Path to the log file
            log_format: Log format (auto-detected if not specified)
            
        Returns:
            Dictionary containing parsed log data
        """
        self.start()
        
        path = Path(log_path)
        if not path.exists():
            self.logger.error(f"Log file not found: {log_path}")
            self.stop()
            return {'error': f"Log file not found: {log_path}"}
        
        # Auto-detect format if not specified
        if not log_format:
            log_format = self._detect_format(path)
            self.logger.info(f"Auto-detected log format: {log_format}")
        
        # Parse the log file
        entries = list(self._parse_file(path, log_format))
        
        # Convert to DataFrame
        df = pd.DataFrame(entries) if entries else pd.DataFrame()
        
        self.stop()
        
        return {
            'file': str(path),
            'format': log_format,
            'total_entries': len(entries),
            'entries': entries,
            'dataframe': df,
            'summary': self.get_summary()
        }
    
    def _detect_format(self, path: Path) -> str:
        """
        Auto-detect log format by examining file content.
        
        Args:
            path: Path to log file
            
        Returns:
            Detected format name
        """
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                # Read first few lines
                sample_lines = [f.readline() for _ in range(10)]
            
            for format_name, format_info in LOG_PATTERNS.items():
                if format_name == 'generic':
                    continue
                    
                pattern = re.compile(format_info['pattern'])
                matches = sum(1 for line in sample_lines if pattern.match(line.strip()))
                
                if matches >= 3:  # At least 3 lines match
                    return format_name
            
            return 'generic'
            
        except Exception as e:
            self.logger.warning(f"Format detection failed: {e}")
            return 'generic'
    
    def _parse_file(
        self,
        path: Path,
        log_format: str
    ) -> Generator[Dict[str, Any], None, None]:
        """
        Parse log file line by line.
        
        Args:
            path: Path to log file
            log_format: Log format to use
            
        Yields:
            Parsed log entries as dictionaries
        """
        format_info = LOG_PATTERNS.get(log_format, LOG_PATTERNS['generic'])
        pattern = re.compile(format_info['pattern'])
        fields = format_info['fields']
        
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                line_count = 0
                for line in f:
                    if line_count >= self.max_lines:
                        self.logger.warning(f"Reached max lines limit: {self.max_lines}")
                        break
                    
                    line = line.strip()
                    if not line:
                        continue
                    
                    match = pattern.match(line)
                    if match:
                        entry = dict(zip(fields, match.groups()))
                        entry['line_number'] = line_count + 1
                        entry['raw'] = line
                        yield entry
                    else:
                        # Unmatched line
                        yield {
                            'raw': line,
                            'line_number': line_count + 1,
                            'parse_error': True
                        }
                    
                    line_count += 1
                    
        except Exception as e:
            self.logger.error(f"Error parsing log file: {e}")
    
    def parse_line(self, line: str, log_format: str = 'generic') -> Dict[str, Any]:
        """
        Parse a single log line.
        
        Args:
            line: Log line to parse
            log_format: Log format to use
            
        Returns:
            Parsed log entry
        """
        format_info = LOG_PATTERNS.get(log_format, LOG_PATTERNS['generic'])
        pattern = re.compile(format_info['pattern'])
        fields = format_info['fields']
        
        match = pattern.match(line.strip())
        if match:
            return dict(zip(fields, match.groups()))
        
        return {'raw': line, 'parse_error': True}


class LogAggregator:
    """
    Aggregates and summarizes log data.
    
    Provides statistics and grouping capabilities for log analysis.
    """
    
    def __init__(self, df: pd.DataFrame):
        """
        Initialize with a log DataFrame.
        
        Args:
            df: Pandas DataFrame containing parsed log data
        """
        self.df = df
    
    def count_by_field(self, field: str) -> Dict[str, int]:
        """Count occurrences by field value."""
        if field not in self.df.columns:
            return {}
        return self.df[field].value_counts().to_dict()
    
    def filter_by_field(self, field: str, value: Any) -> pd.DataFrame:
        """Filter DataFrame by field value."""
        if field not in self.df.columns:
            return pd.DataFrame()
        return self.df[self.df[field] == value]
    
    def search(self, pattern: str, field: str = 'raw') -> pd.DataFrame:
        """Search for pattern in specified field."""
        if field not in self.df.columns:
            return pd.DataFrame()
        return self.df[self.df[field].str.contains(pattern, case=False, na=False)]
    
    def get_top_ips(self, n: int = 10) -> Dict[str, int]:
        """Get top N IP addresses by occurrence."""
        if 'ip' not in self.df.columns:
            return {}
        return self.df['ip'].value_counts().head(n).to_dict()
    
    def get_status_distribution(self) -> Dict[str, int]:
        """Get HTTP status code distribution."""
        if 'status' not in self.df.columns:
            return {}
        return self.df['status'].value_counts().to_dict()
    
    def get_time_distribution(self, time_field: str = 'timestamp') -> Dict[str, int]:
        """Get distribution by hour of day."""
        if time_field not in self.df.columns:
            return {}
        # This would need timestamp parsing - simplified for MVP
        return {}
