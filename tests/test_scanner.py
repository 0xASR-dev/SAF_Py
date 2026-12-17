"""
Tests for Scanner Module
"""

import time

import pytest
from saf_py.modules.scanner import PortScanner, VulnerabilityMapper


class TestPortScanner:
    """Test cases for PortScanner"""
    
    def test_scanner_initialization(self):
        """Test scanner initializes correctly"""
        scanner = PortScanner()
        assert scanner.name == 'port_scanner'
        assert scanner.default_ports is not None
    
    def test_localhost_scan(self):
        """Test scanning localhost"""
        scanner = PortScanner()
        results = scanner.run(target='127.0.0.1', ports='80,443,8080')
        
        assert 'target' in results
        assert 'open_ports' in results
        assert results['target'] == '127.0.0.1'
    
    def test_invalid_target(self):
        """Test handling of invalid target"""
        scanner = PortScanner()
        results = scanner.run(target='invalid.nonexistent.host.xyz', ports='80')
        
        # Should handle gracefully - either error or empty results
        assert isinstance(results, dict)
    
    def test_quick_scan(self):
        """Test quick scan method"""
        scanner = PortScanner()
        results = scanner.quick_scan('127.0.0.1')
        assert 'open_ports' in results

    def test_cancel_check_stops_submitting_ports(self, monkeypatch):
        cancelled = {'value': False}
        checked_ports = []

        def check_port(self, target, port, timeout):  # replaces a method, so takes self
            checked_ports.append(port)
            if len(checked_ports) == 2:
                cancelled['value'] = True
            time.sleep(0.02)  # real port checks take time; instant fakes finish before cancel
            return False, None

        monkeypatch.setattr(PortScanner, '_check_port', check_port)
        scanner = PortScanner(cancel_check=lambda: cancelled['value'])
        scanner.max_threads = 1

        results = scanner.run(target='127.0.0.1', ports='1-20')

        assert results['open_ports'] == []
        assert 2 <= len(checked_ports) < 20  # some ports ran, then cancel stopped the rest


class TestVulnerabilityMapper:
    """Test cases for VulnerabilityMapper"""
    
    def test_mapper_initialization(self):
        """Test mapper initializes correctly"""
        mapper = VulnerabilityMapper()
        assert mapper.name == 'vulnerability_mapper'
        assert mapper.vuln_db is not None
    
    def test_vulnerability_mapping(self):
        """Test vulnerability mapping from scan results"""
        mapper = VulnerabilityMapper()
        
        # Mock scan results
        scan_results = {
            'target': '192.168.1.1',
            'open_ports': [
                {'port': 21, 'service': 'FTP', 'state': 'open'},
                {'port': 22, 'service': 'SSH', 'state': 'open'},
                {'port': 23, 'service': 'Telnet', 'state': 'open'},
            ]
        }
        
        results = mapper.run(scan_results)
        
        assert 'total_vulnerabilities' in results
        assert 'risk_score' in results
        assert 'vulnerabilities' in results
        assert results['total_vulnerabilities'] > 0
    
    def test_check_service(self):
        """Test checking vulnerabilities for a service"""
        mapper = VulnerabilityMapper()
        
        ftp_vulns = mapper.check_service('FTP')
        assert len(ftp_vulns) > 0
        
        unknown_vulns = mapper.check_service('UnknownService')
        assert len(unknown_vulns) == 0
    
    def test_risk_score_calculation(self):
        """Test risk score is calculated correctly"""
        mapper = VulnerabilityMapper()
        
        # High-risk services
        scan_results = {
            'target': 'test',
            'open_ports': [
                {'port': 23, 'service': 'Telnet', 'state': 'open'},
                {'port': 3306, 'service': 'MySQL', 'state': 'open'},
            ]
        }
        
        results = mapper.run(scan_results)
        
        assert results['risk_score'] > 0
        assert results['risk_level'] in ['MINIMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
