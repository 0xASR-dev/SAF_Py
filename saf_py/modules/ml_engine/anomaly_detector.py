"""
ML Anomaly Detector Module for SAF-Py
=====================================

Machine learning-based anomaly detection for security data.
"""

import numpy as np
import pandas as pd
from typing import Any, Dict, List, Optional, Union
from datetime import datetime

from saf_py.core.base_module import BaseModule, Finding
from saf_py.config.settings import Settings

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


class AnomalyDetector(BaseModule):
    """
    ML-based anomaly detection engine.
    
    Uses Isolation Forest and statistical methods to detect
    anomalies in security-related data.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the anomaly detector.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('anomaly_detector', config)
        settings = Settings()
        
        self.contamination = self.config.get(
            'contamination',
            settings.get('ml_engine.contamination', 0.1)
        )
        self.n_estimators = self.config.get(
            'n_estimators',
            settings.get('ml_engine.n_estimators', 100)
        )
        self.random_state = self.config.get(
            'random_state',
            settings.get('ml_engine.random_state', 42)
        )
        self.anomaly_threshold = self.config.get(
            'anomaly_threshold',
            settings.get('ml_engine.anomaly_threshold', 0.5)
        )
        
        self.model: Optional[Any] = None
        self.scaler: Optional[Any] = None
        self.is_fitted = False
        
        if not SKLEARN_AVAILABLE:
            self.logger.warning("scikit-learn not available, ML features limited")
    
    def run(
        self,
        data: Union[pd.DataFrame, np.ndarray, List[Dict[str, Any]]],
        feature_columns: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Detect anomalies in the provided data.
        
        Args:
            data: Input data (DataFrame, array, or list of dicts)
            feature_columns: Columns to use for detection (if DataFrame)
            
        Returns:
            Dictionary containing anomaly detection results
        """
        self.start()
        
        # Convert data to proper format
        df, features = self._prepare_data(data, feature_columns)
        
        if features is None or len(features) == 0:
            self.logger.error("No valid features found for analysis")
            self.stop()
            return {'error': 'No valid features for analysis'}
        
        findings = []
        
        if SKLEARN_AVAILABLE:
            # Isolation Forest detection
            if_results = self._isolation_forest_detection(features)
            findings.extend(if_results['findings'])
        
        # Statistical detection (always available)
        stat_results = self._statistical_detection(features, df)
        findings.extend(stat_results['findings'])
        
        # One finding per record, with the original log line as evidence
        findings = self._merge_by_row(findings, df)
        
        # Add findings to results
        for finding in findings:
            self.add_result(finding)
        
        self.stop()
        
        return {
            'total_samples': len(features),
            'total_anomalies': len(findings),
            'anomaly_rate': len(findings) / len(features) if len(features) > 0 else 0,
            'findings': findings,
            'summary': self.get_summary()
        }
    
    def _prepare_data(
        self,
        data: Union[pd.DataFrame, np.ndarray, List[Dict[str, Any]]],
        feature_columns: Optional[List[str]] = None
    ) -> tuple:
        """
        Prepare data for analysis.
        
        Returns:
            Tuple of (DataFrame, feature_array)
        """
        if isinstance(data, list):
            df = pd.DataFrame(data)
        elif isinstance(data, np.ndarray):
            df = pd.DataFrame(data)
        else:
            df = data.copy()
        
        if df.empty:
            return df, None
        
        # Select numeric columns for ML
        if feature_columns:
            numeric_cols = [c for c in feature_columns if c in df.columns]
        else:
            numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        
        if not numeric_cols:
            # Try to extract numeric features from log data
            numeric_cols = self._extract_numeric_features(df)
        
        if not numeric_cols:
            return df, None
        
        features = df[numeric_cols].values
        
        # Handle missing values
        features = np.nan_to_num(features, nan=0.0)
        
        return df, features
    
    def _extract_numeric_features(self, df: pd.DataFrame) -> List[str]:
        """
        Build numeric features from parsed log columns.
        
        The line number is deliberately not used: where a line sits in the
        file says nothing about whether it is suspicious.
        
        Args:
            df: Input DataFrame (modified in place with the new columns)
            
        Returns:
            List of created numeric column names
        """
        created_cols = []
        
        text_col = 'message' if 'message' in df.columns else ('raw' if 'raw' in df.columns else None)
        if text_col:
            text = df[text_col].fillna('').astype(str)
            df['msg_length'] = text.str.len()
            df['is_failure'] = text.str.contains(r'fail|invalid|denied|error', case=False).astype(int)
            created_cols += ['msg_length', 'is_failure']
        
        if 'status' in df.columns:
            df['status_num'] = pd.to_numeric(df['status'], errors='coerce').fillna(0)
            created_cols.append('status_num')
        
        if 'size' in df.columns:
            df['size_num'] = pd.to_numeric(df['size'], errors='coerce').fillna(0)
            created_cols.append('size_num')
        
        if 'path' in df.columns:
            df['path_length'] = df['path'].fillna('').astype(str).str.len()
            created_cols.append('path_length')
        
        if 'ip' in df.columns:
            # How busy this client is compared with the others
            df['ip_request_count'] = df.groupby('ip')['ip'].transform('count').fillna(0)
            created_cols.append('ip_request_count')
        
        return created_cols
    
    def _merge_by_row(self, findings: List[Dict[str, Any]], df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Combine findings for the same record into one, quoting the log line when available."""
        by_row: Dict[int, List[Dict[str, Any]]] = {}
        for f in findings:
            by_row.setdefault(f['metadata']['index'], []).append(f)
        
        rank = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
        names = {'isolation_forest': 'Isolation Forest', 'z_score': 'z-score outlier check'}
        merged = []
        for idx, group in sorted(by_row.items()):
            row = df.iloc[idx] if idx < len(df) else None
            raw = row['raw'] if row is not None and 'raw' in df.columns else None
            line = int(row['line_number']) if row is not None and 'line_number' in df.columns else idx + 1
            methods = sorted({g['metadata']['method'] for g in group})
            label = f'log line {line}' if raw is not None else f'record {line}'
            merged.append(Finding(
                title=f'Anomalous {label}',
                description=(f"Flagged by {' and '.join(names.get(m, m) for m in methods)}. "
                             "ML output is a hint to investigate, not proof of an attack."),
                severity=max((g['severity'] for g in group), key=lambda s: rank.get(s, 0)),
                category='ml_anomaly',
                evidence=str(raw) if raw is not None else '; '.join(g['evidence'] for g in group),
                recommendation='Review this entry and the activity around it.',
                metadata={'line_number': line, 'index': int(idx), 'methods': methods,
                          'details': [g['evidence'] for g in group]}
            ).to_dict())
        return merged
    
    def _isolation_forest_detection(
        self,
        features: np.ndarray
    ) -> Dict[str, Any]:
        """
        Detect anomalies using Isolation Forest.
        
        Args:
            features: Feature array
            
        Returns:
            Detection results with findings
        """
        findings = []
        
        try:
            # Scale features
            self.scaler = StandardScaler()
            scaled_features = self.scaler.fit_transform(features)
            
            # Train Isolation Forest
            self.model = IsolationForest(
                contamination=self.contamination,
                n_estimators=self.n_estimators,
                random_state=self.random_state,
                n_jobs=-1
            )
            
            # Predict anomalies (-1 = anomaly, 1 = normal)
            predictions = self.model.fit_predict(scaled_features)
            scores = self.model.decision_function(scaled_features)
            
            self.is_fitted = True
            
            # Find anomalies
            anomaly_indices = np.where(predictions == -1)[0]
            
            for idx in anomaly_indices:
                score = float(scores[idx])
                confidence = self._score_to_confidence(score)
                
                finding = Finding(
                    title='ML Anomaly Detected',
                    description=f'Isolation Forest detected anomalous behavior at index {idx}',
                    severity=self._confidence_to_severity(confidence),
                    category='ml_anomaly',
                    evidence=f'Anomaly score: {score:.4f}, Confidence: {confidence:.2%}',
                    metadata={
                        'index': int(idx),
                        'score': score,
                        'confidence': confidence,
                        'method': 'isolation_forest'
                    }
                )
                findings.append(finding.to_dict())
            
            return {
                'anomaly_count': len(anomaly_indices),
                'findings': findings,
                'predictions': predictions,
                'scores': scores
            }
            
        except Exception as e:
            self.logger.error(f"Isolation Forest detection failed: {e}")
            return {'anomaly_count': 0, 'findings': [], 'error': str(e)}
    
    def _statistical_detection(
        self,
        features: np.ndarray,
        df: pd.DataFrame
    ) -> Dict[str, Any]:
        """
        Detect anomalies using statistical methods.
        
        Args:
            features: Feature array
            df: Original DataFrame
            
        Returns:
            Detection results with findings
        """
        findings = []
        
        try:
            # Z-score based detection for each feature
            for col_idx in range(features.shape[1]):
                col_data = features[:, col_idx]
                
                mean = np.mean(col_data)
                std = np.std(col_data)
                
                if std == 0:
                    continue
                
                z_scores = np.abs((col_data - mean) / std)
                
                # Find outliers (z-score > 3)
                outlier_indices = np.where(z_scores > 3)[0]
                
                for idx in outlier_indices:
                    z_score = float(z_scores[idx])
                    value = float(col_data[idx])
                    
                    finding = Finding(
                        title='Statistical Outlier Detected',
                        description=f'Value {value:.2f} is {z_score:.1f} standard deviations from mean',
                        severity='LOW' if z_score < 4 else 'MEDIUM',
                        category='statistical_anomaly',
                        evidence=f'Z-score: {z_score:.2f}, Value: {value:.2f}, Mean: {mean:.2f}',
                        metadata={
                            'index': int(idx),
                            'z_score': z_score,
                            'value': value,
                            'mean': mean,
                            'std': std,
                            'method': 'z_score'
                        }
                    )
                    findings.append(finding.to_dict())
            
        except Exception as e:
            self.logger.warning(f"Statistical detection error: {e}")
        
        return {'findings': findings}
    
    def _score_to_confidence(self, score: float) -> float:
        """
        Convert anomaly score to confidence level.
        
        Args:
            score: Raw anomaly score
            
        Returns:
            Confidence level (0-1)
        """
        # Isolation Forest scores are negative for anomalies
        # More negative = more anomalous
        # Typical range is roughly -0.5 to 0.5
        confidence = min(1.0, max(0.0, 0.5 - score))
        return confidence
    
    def _confidence_to_severity(self, confidence: float) -> str:
        """
        Convert confidence to severity level.
        
        Args:
            confidence: Confidence level (0-1)
            
        Returns:
            Severity string
        """
        # Capped at MEDIUM: anomalies are statistical hints, not confirmed threats,
        # and Isolation Forest flags a fixed share of records on every run
        return 'MEDIUM' if confidence >= 0.7 else 'LOW'
    
    def predict(self, new_data: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict anomalies on new data using fitted model.
        
        Args:
            new_data: New data to classify
            
        Returns:
            Array of predictions (-1 = anomaly, 1 = normal)
        """
        if not self.is_fitted or self.model is None:
            raise ValueError("Model not fitted. Call run() first.")
        
        if isinstance(new_data, pd.DataFrame):
            features = new_data.select_dtypes(include=[np.number]).values
        else:
            features = new_data
        
        scaled = self.scaler.transform(features)
        return self.model.predict(scaled)
    
    def get_anomaly_scores(
        self,
        data: Union[pd.DataFrame, np.ndarray]
    ) -> np.ndarray:
        """
        Get anomaly scores for data.
        
        Args:
            data: Data to score
            
        Returns:
            Array of anomaly scores
        """
        if not self.is_fitted or self.model is None:
            raise ValueError("Model not fitted. Call run() first.")
        
        if isinstance(data, pd.DataFrame):
            features = data.select_dtypes(include=[np.number]).values
        else:
            features = data
        
        scaled = self.scaler.transform(features)
        return self.model.decision_function(scaled)
