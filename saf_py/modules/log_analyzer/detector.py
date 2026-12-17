"""
Threat Detector Module for SAF-Py
=================================

Detects security threats and anomalies in log data.
"""

import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from collections import defaultdict
import pandas as pd

from saf_py.core.base_module import BaseModule, Finding
from saf_py.config.settings import Settings


# Detection rules
DETECTION_RULES = [
    {
        'id': 'BRUTE-001',
        'name': 'Brute Force Attempt',
        'pattern': r'(failed|invalid|bad)\s+(password|login|auth)',
        'severity': 'HIGH',
        'category': 'authentication',
        'description': 'Potential brute force attack detected'
    },
    {
        'id': 'PRIV-001',
        'name': 'Privilege Escalation Attempt',
        'pattern': r'(sudo|su|privilege|root)\s*(failed|error|denied)',
        'severity': 'CRITICAL',
        'category': 'privilege_escalation',
        'description': 'Potential privilege escalation attempt'
    },
    {
        'id': 'SSH-001',
        'name': 'SSH Failed Login',
        'pattern': r'sshd.*Failed\s+password',
        'severity': 'MEDIUM',
        'category': 'authentication',
        'description': 'SSH authentication failure'
    },
    {
        'id': 'SQL-001',
        'name': 'SQL Injection Attempt',
        'pattern': r"(union\s+select|drop\s+table|'\s*or\s*'|;\s*--)",
        'severity': 'CRITICAL',
        'category': 'injection',
        'description': 'Potential SQL injection attack'
    },
    {
        'id': 'XSS-001',
        'name': 'XSS Attempt',
        'pattern': r'(<script|javascript:|on\w+\s*=)',
        'severity': 'HIGH',
        'category': 'injection',
        'description': 'Potential cross-site scripting attack'
    },
    {
        'id': 'PATH-001',
        'name': 'Path Traversal Attempt',
        'pattern': r'\.\./|\.\.\\',
        'severity': 'HIGH',
        'category': 'injection',
        'description': 'Potential path traversal attack'
    },
    {
        'id': 'CMD-001',
        'name': 'Command Injection Attempt',
        'pattern': r'[;&|]\s*(cat|ls|wget|curl|bash|sh|nc|netcat)',
        'severity': 'CRITICAL',
        'category': 'injection',
        'description': 'Potential command injection attack'
    },
    {
        'id': 'SCAN-001',
        'name': 'Port Scan Detected',
        'pattern': r'(connection refused|no route|port\s*\d+.*refused)',
        'severity': 'MEDIUM',
        'category': 'reconnaissance',
        'description': 'Potential port scanning activity'
    },
    {
        'id': 'SESS-001',
        'name': 'Session Hijacking Indicator',
        'pattern': r'session\s*(hijack|invalid|expired|mismatch)',
        'severity': 'HIGH',
        'category': 'session',
        'description': 'Potential session hijacking attempt'
    },
    {
        'id': 'ACC-001',
        'name': 'Account Lockout',
        'pattern': r'(account|user)\s*(locked|disabled|blocked)',
        'severity': 'MEDIUM',
        'category': 'authentication',
        'description': 'Account lockout event detected'
    }
]


class ThreatDetector(BaseModule):
    """
    Threat detection engine for log analysis.
    
    Uses rule-based pattern matching and frequency analysis
    to detect security threats in log data.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the threat detector.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('threat_detector', config)
        settings = Settings()
        
        self.failed_login_threshold = self.config.get(
            'failed_login_threshold',
            settings.get('log_analyzer.failed_login_threshold', 5)
        )
        self.time_window_minutes = self.config.get(
            'time_window_minutes',
            settings.get('log_analyzer.time_window_minutes', 10)
        )
        
        # Compile detection patterns
        self.rules = []
        for rule in DETECTION_RULES:
            self.rules.append({
                **rule,
                'compiled': re.compile(rule['pattern'], re.IGNORECASE)
            })
    
    def run(
        self,
        log_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Analyze parsed log data for threats.
        
        Args:
            log_data: Parsed log data from LogParser
            
        Returns:
            Dictionary containing threat findings
        """
        self.start()
        
        entries = log_data.get('entries', [])
        df = log_data.get('dataframe')
        if df is None:
            # Callers may pass entries only; build the frame so frequency/IP checks still run
            df = pd.DataFrame(entries)
        
        findings = []
        
        # Pattern-based detection
        pattern_findings = self._pattern_detection(entries)
        findings.extend(pattern_findings)
        
        # Frequency-based detection
        if not df.empty:
            freq_findings = self._frequency_detection(df)
            findings.extend(freq_findings)
        
        # IP-based detection
        if 'ip' in df.columns:
            ip_findings = self._ip_analysis(df)
            findings.extend(ip_findings)
        
        # Add all findings to results
        for finding in findings:
            self.add_result(finding)
        
        # Calculate severity distribution
        severity_counts = defaultdict(int)
        for f in findings:
            severity_counts[f.get('severity', 'INFO')] += 1
        
        self.stop()
        
        return {
            'total_entries_analyzed': len(entries),
            'total_threats': len(findings),
            'severity_counts': dict(severity_counts),
            'findings': findings,
            'summary': self.get_summary()
        }
    
    def _pattern_detection(self, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect threats using pattern matching.
        
        Args:
            entries: Log entries to analyze
            
        Returns:
            List of threat findings
        """
        findings = []
        
        for entry in entries:
            raw_line = entry.get('raw', '') or entry.get('message', '')
            
            for rule in self.rules:
                if rule['compiled'].search(raw_line):
                    finding = Finding(
                        title=rule['name'],
                        description=rule['description'],
                        severity=rule['severity'],
                        category=rule['category'],
                        evidence=raw_line[:500],  # Truncate long lines
                        metadata={
                            'rule_id': rule['id'],
                            'line_number': entry.get('line_number'),
                            'timestamp': entry.get('timestamp')
                        }
                    )
                    findings.append(finding.to_dict())
        
        return findings
    
    def _frequency_detection(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """
        Detect anomalies using frequency analysis.
        
        Args:
            df: Log DataFrame
            
        Returns:
            List of frequency-based findings
        """
        findings = []
        
        # Detect repeated failures from same source
        if 'ip' in df.columns and 'message' in df.columns:
            # Count failed attempts per IP
            fail_pattern = re.compile(r'(fail|invalid|denied|error)', re.IGNORECASE)
            
            df['is_failure'] = df['message'].fillna('').apply(
                lambda x: bool(fail_pattern.search(str(x)))
            )
            
            failure_df = df[df['is_failure']]
            
            if not failure_df.empty:
                ip_counts = failure_df['ip'].value_counts()
                
                for ip, count in ip_counts.items():
                    if count >= self.failed_login_threshold:
                        finding = Finding(
                            title='Repeated Failures from IP',
                            description=f'{count} failed attempts from {ip}',
                            severity='HIGH' if count >= 10 else 'MEDIUM',
                            category='brute_force',
                            evidence=f'IP: {ip}, Failure count: {count}',
                            recommendation='Consider blocking or rate-limiting this IP',
                            metadata={'ip': ip, 'count': int(count)}
                        )
                        findings.append(finding.to_dict())
        
        return findings
    
    def _ip_analysis(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """
        Analyze IP address patterns.
        
        Args:
            df: Log DataFrame
            
        Returns:
            List of IP-based findings
        """
        findings = []
        
        if 'ip' not in df.columns:
            return findings
        
        ip_counts = df['ip'].value_counts()
        
        # Detect high-volume IPs (potential bot/scanner)
        total_entries = len(df)
        threshold = total_entries * 0.3  # 30% of all traffic
        
        for ip, count in ip_counts.head(5).items():
            if count > threshold:
                finding = Finding(
                    title='High Volume IP Detected',
                    description=f'IP {ip} generated {count} requests ({count/total_entries*100:.1f}% of traffic)',
                    severity='MEDIUM',
                    category='traffic_analysis',
                    evidence=f'IP: {ip}, Requests: {count}',
                    metadata={'ip': ip, 'count': int(count), 'percentage': count/total_entries*100}
                )
                findings.append(finding.to_dict())
        
        return findings
    
    def add_rule(
        self,
        rule_id: str,
        name: str,
        pattern: str,
        severity: str,
        category: str,
        description: str
    ) -> None:
        """
        Add a custom detection rule.
        
        Args:
            rule_id: Unique rule identifier
            name: Rule name
            pattern: Detection regex pattern
            severity: Severity level
            category: Rule category
            description: Rule description
        """
        self.rules.append({
            'id': rule_id,
            'name': name,
            'pattern': pattern,
            'severity': severity,
            'category': category,
            'description': description,
            'compiled': re.compile(pattern, re.IGNORECASE)
        })
        self.logger.info(f"Added custom rule: {rule_id}")
    
    def check_line(self, line: str) -> List[Dict[str, Any]]:
        """
        Check a single line for threats.
        
        Args:
            line: Log line to check
            
        Returns:
            List of matching rules
        """
        matches = []
        for rule in self.rules:
            if rule['compiled'].search(line):
                matches.append({
                    'rule_id': rule['id'],
                    'name': rule['name'],
                    'severity': rule['severity'],
                    'category': rule['category']
                })
        return matches
