"""
Tests for Alerting Module
"""

import pytest
from saf_py.modules.alerting import AlertManager


class TestAlertManager:
    """Test cases for AlertManager"""
    
    def test_manager_initialization(self):
        """Test manager initializes correctly"""
        manager = AlertManager()
        assert manager.name == 'alert_manager'
        assert manager.console_output is not None
    
    def test_create_alert(self):
        """Test creating an alert"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        alert = manager.create_alert(
            title='Test Alert',
            message='This is a test alert',
            severity='HIGH',
            source='test',
            category='test'
        )
        
        assert alert.title == 'Test Alert'
        assert alert.severity == 'HIGH'
        assert alert.id.startswith('ALERT-')
    
    def test_alert_from_finding(self):
        """Test creating alert from finding dictionary"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        finding = {
            'title': 'Finding Alert',
            'description': 'Test finding',
            'severity': 'CRITICAL',
            'category': 'vulnerability'
        }
        
        alert = manager.alert_from_finding(finding, source='scanner')
        
        assert alert.title == 'Finding Alert'
        assert alert.severity == 'CRITICAL'
    
    def test_get_alerts_filtered(self):
        """Test filtering alerts"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        manager.create_alert('Alert 1', 'Msg 1', 'LOW', 'test', 'cat1')
        manager.create_alert('Alert 2', 'Msg 2', 'HIGH', 'test', 'cat2')
        manager.create_alert('Alert 3', 'Msg 3', 'HIGH', 'scanner', 'cat1')
        
        # Filter by severity
        high_alerts = manager.get_alerts(severity='HIGH')
        assert len(high_alerts) == 2
        
        # Filter by category
        cat1_alerts = manager.get_alerts(category='cat1')
        assert len(cat1_alerts) == 2
        
        # Filter by source
        scanner_alerts = manager.get_alerts(source='scanner')
        assert len(scanner_alerts) == 1
    
    def test_acknowledge_alert(self):
        """Test acknowledging an alert"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        alert = manager.create_alert('Test', 'Message', 'INFO')
        
        assert not alert.acknowledged
        
        result = manager.acknowledge_alert(alert.id)
        
        assert result is True
        assert alert.acknowledged is True
    
    def test_get_statistics(self):
        """Test getting alert statistics"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        manager.create_alert('Alert 1', 'Msg', 'LOW')
        manager.create_alert('Alert 2', 'Msg', 'HIGH')
        manager.create_alert('Alert 3', 'Msg', 'CRITICAL')
        
        stats = manager.get_statistics()
        
        assert stats['total_alerts'] == 3
        assert stats['severity_distribution']['LOW'] == 1
        assert stats['severity_distribution']['HIGH'] == 1
        assert stats['severity_distribution']['CRITICAL'] == 1
    
    def test_severity_threshold(self):
        """Test minimum severity threshold"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        manager.set_min_severity('HIGH')
        
        # These should be processed
        manager.create_alert('High Alert', 'Msg', 'HIGH')
        manager.create_alert('Critical Alert', 'Msg', 'CRITICAL')
        
        # This should be ignored due to threshold
        manager.create_alert('Low Alert', 'Msg', 'LOW')
        
        # Only HIGH and CRITICAL should be in the list
        assert len(manager.alerts) == 2
    
    def test_clear_alerts(self):
        """Test clearing all alerts"""
        manager = AlertManager({'console_output': False, 'log_to_file': False})
        
        manager.create_alert('Alert 1', 'Msg', 'INFO')
        manager.create_alert('Alert 2', 'Msg', 'INFO')
        
        assert len(manager.alerts) == 2
        
        manager.clear_alerts()
        
        assert len(manager.alerts) == 0
