"""
Tests for Log Analyzer Module
"""

import pytest
import os
from pathlib import Path
from saf_py.modules.log_analyzer import LogParser, ThreatDetector


# Get path to sample logs
SAMPLE_LOGS_DIR = Path(__file__).parent.parent / 'data' / 'sample_logs'


class TestLogParser:
    """Test cases for LogParser"""
    
    def test_parser_initialization(self):
        """Test parser initializes correctly"""
        parser = LogParser()
        assert parser.name == 'log_parser'
    
    def test_parse_auth_log(self):
        """Test parsing auth log"""
        log_path = SAMPLE_LOGS_DIR / 'auth.log'
        
        if log_path.exists():
            parser = LogParser()
            results = parser.run(str(log_path))
            
            assert 'total_entries' in results
            assert 'entries' in results
            assert results['total_entries'] > 0
    
    def test_parse_access_log(self):
        """Test parsing access log"""
        log_path = SAMPLE_LOGS_DIR / 'access.log'
        
        if log_path.exists():
            parser = LogParser()
            results = parser.run(str(log_path))
            
            assert 'total_entries' in results
            assert results['format'] in ['apache', 'nginx', 'generic']
    
    def test_parse_nonexistent_file(self):
        """Test handling of nonexistent file"""
        parser = LogParser()
        results = parser.run('/path/to/nonexistent/file.log')
        
        assert 'error' in results
    
    def test_parse_single_line(self):
        """Test parsing single log line"""
        parser = LogParser()
        
        auth_line = 'Jan  3 10:15:23 server sshd[12345]: Failed password for root from 192.168.1.1 port 22 ssh2'
        result = parser.parse_line(auth_line, 'auth')
        
        assert 'message' in result or 'raw' in result


class TestThreatDetector:
    """Test cases for ThreatDetector"""
    
    def test_detector_initialization(self):
        """Test detector initializes correctly"""
        detector = ThreatDetector()
        assert detector.name == 'threat_detector'
        assert len(detector.rules) > 0
    
    def test_detect_brute_force(self):
        """Test detection of brute force attempts"""
        detector = ThreatDetector()
        
        # Mock log data with failed login attempts
        log_data = {
            'entries': [
                {'raw': 'Failed password for root from 192.168.1.1', 'message': 'Failed password for root'},
                {'raw': 'Failed password for admin from 192.168.1.1', 'message': 'Failed password for admin'},
                {'raw': 'Invalid user test from 192.168.1.1', 'message': 'Invalid user test'},
            ],
            'dataframe': None
        }
        
        results = detector.run(log_data)
        
        assert 'total_threats' in results
        assert 'findings' in results
        assert results['total_threats'] > 0
    
    def test_detect_sql_injection(self):
        """Test detection of SQL injection attempts"""
        detector = ThreatDetector()
        
        log_data = {
            'entries': [
                {'raw': "GET /user?id=1' OR '1'='1", 'message': "SQL injection attempt"},
                {'raw': "GET /search?q=; DROP TABLE users;--", 'message': "SQL injection"},
            ],
            'dataframe': None
        }
        
        results = detector.run(log_data)
        
        assert results['total_threats'] > 0
        
        # Check for SQL injection finding
        categories = [f.get('category') for f in results['findings']]
        assert 'injection' in categories
    
    def test_detect_xss(self):
        """Test detection of XSS attempts"""
        detector = ThreatDetector()
        
        log_data = {
            'entries': [
                {'raw': "GET /page?name=<script>alert('xss')</script>", 'message': "XSS attempt"},
            ],
            'dataframe': None
        }
        
        results = detector.run(log_data)
        assert results['total_threats'] > 0
    
    def test_check_single_line(self):
        """Test checking single line for threats"""
        detector = ThreatDetector()
        
        malicious_line = "Failed password for root from 10.0.0.1"
        matches = detector.check_line(malicious_line)
        
        assert len(matches) > 0
    
    def test_add_custom_rule(self):
        """Test adding custom detection rule"""
        detector = ThreatDetector()
        initial_count = len(detector.rules)
        
        detector.add_rule(
            rule_id='CUSTOM-001',
            name='Custom Test Rule',
            pattern=r'custom_pattern',
            severity='HIGH',
            category='test',
            description='Test custom rule'
        )
        
        assert len(detector.rules) == initial_count + 1
