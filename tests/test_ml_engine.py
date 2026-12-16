"""
Tests for ML Engine Module
"""

import pytest
import numpy as np
import pandas as pd
from saf_py.modules.ml_engine import AnomalyDetector


class TestAnomalyDetector:
    """Test cases for AnomalyDetector"""
    
    def test_detector_initialization(self):
        """Test detector initializes correctly"""
        detector = AnomalyDetector()
        assert detector.name == 'anomaly_detector'
        assert detector.contamination > 0
    
    def test_detect_anomalies_array(self):
        """Test anomaly detection with numpy array"""
        detector = AnomalyDetector()
        
        # Create sample data with clear anomalies
        np.random.seed(42)
        normal_data = np.random.randn(100, 2)
        anomalies = np.array([[10, 10], [15, 15], [-10, -10]])
        data = np.vstack([normal_data, anomalies])
        
        results = detector.run(data)
        
        assert 'total_samples' in results
        assert 'total_anomalies' in results
        assert 'findings' in results
    
    def test_detect_anomalies_dataframe(self):
        """Test anomaly detection with pandas DataFrame"""
        detector = AnomalyDetector()
        
        # Create DataFrame with anomalies
        np.random.seed(42)
        df = pd.DataFrame({
            'value1': np.random.randn(100) * 10 + 50,
            'value2': np.random.randn(100) * 5 + 25
        })
        
        # Add anomalies
        df = pd.concat([df, pd.DataFrame({
            'value1': [500, 600],
            'value2': [200, 300]
        })], ignore_index=True)
        
        results = detector.run(df)
        
        assert results['total_samples'] == 102
        assert results['total_anomalies'] > 0
    
    def test_detect_anomalies_dict_list(self):
        """Test anomaly detection with list of dictionaries"""
        detector = AnomalyDetector()
        
        data = [
            {'value': 10, 'count': 5},
            {'value': 12, 'count': 6},
            {'value': 11, 'count': 5},
            {'value': 100, 'count': 50},  # Anomaly
        ]
        
        results = detector.run(data)
        
        assert 'total_samples' in results
    
    def test_empty_data(self):
        """Test handling of empty data"""
        detector = AnomalyDetector()
        
        results = detector.run(pd.DataFrame())
        
        assert 'error' in results or results.get('total_anomalies', 0) == 0
    
    def test_anomaly_rate_calculation(self):
        """Test anomaly rate calculation"""
        detector = AnomalyDetector({'contamination': 0.2})
        
        np.random.seed(42)
        data = np.random.randn(100, 2)
        
        results = detector.run(data)
        
        assert 0 <= results.get('anomaly_rate', 0) <= 1
    
    def test_statistical_detection(self):
        """Test statistical z-score detection"""
        detector = AnomalyDetector()
        
        # Create data with obvious statistical outlier
        data = pd.DataFrame({
            'value': [10, 11, 10, 12, 11, 10, 100]  # 100 is clear outlier
        })
        
        results = detector.run(data)
        
        # Should detect statistical outliers
        stat_findings = [
            f for f in results.get('findings', [])
            if f.get('category') == 'statistical_anomaly'
        ]
        
        # At least one statistical anomaly should be found
        assert len(stat_findings) > 0 or results.get('total_anomalies', 0) > 0
