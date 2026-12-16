"""
Settings Management for SAF-Py
==============================

Handles loading and accessing configuration from config.yaml
"""

import os
import yaml
from pathlib import Path
from typing import Any, Dict, Optional


class Settings:
    """Configuration manager for SAF-Py framework."""
    
    _instance: Optional['Settings'] = None
    _config: Dict[str, Any] = {}
    
    def __new__(cls):
        """Singleton pattern to ensure single config instance."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._load_config()
        return cls._instance
    
    def _load_config(self) -> None:
        """Load configuration from config.yaml file."""
        config_path = self._find_config_file()
        if config_path and config_path.exists():
            with open(config_path, 'r') as f:
                self._config = yaml.safe_load(f) or {}
        else:
            self._config = self._get_default_config()
    
    def _find_config_file(self) -> Optional[Path]:
        """Find the config.yaml file in project root."""
        # Start from current file and traverse up
        current = Path(__file__).resolve()
        for parent in [current.parent.parent.parent, Path.cwd()]:
            config_path = parent / 'config.yaml'
            if config_path.exists():
                return config_path
        return None
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Return default configuration if config.yaml not found."""
        return {
            'general': {
                'project_name': 'SAF-Py',
                'version': '1.0.0',
                'log_level': 'INFO',
                'output_dir': 'data/reports'
            },
            'scanner': {
                'default_ports': '1-1000',
                'timeout': 30,
                'scan_type': 'SYN',
                'max_threads': 10
            },
            'log_analyzer': {
                'supported_formats': ['auth', 'syslog', 'apache', 'nginx'],
                'max_lines': 100000,
                'failed_login_threshold': 5,
                'time_window_minutes': 10
            },
            'network_monitor': {
                'interface': 'auto',
                'packet_count': 1000,
                'capture_timeout': 60,
                'suspicious_ports': [4444, 5555, 6666, 31337]
            },
            'ml_engine': {
                'contamination': 0.1,
                'n_estimators': 100,
                'random_state': 42,
                'anomaly_threshold': 0.5
            },
            'alerting': {
                'console_output': True,
                'log_to_file': True,
                'alert_log_path': 'data/alerts.log',
                'severity_levels': ['INFO', 'WARNING', 'CRITICAL']
            },
            'reporting': {
                'formats': ['json', 'html'],
                'include_executive_summary': True,
                'include_recommendations': True
            }
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        
        Args:
            key: Configuration key (e.g., 'scanner.timeout')
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self._config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def get_section(self, section: str) -> Dict[str, Any]:
        """Get an entire configuration section."""
        return self._config.get(section, {})
    
    @property
    def scanner(self) -> Dict[str, Any]:
        """Get scanner configuration."""
        return self.get_section('scanner')
    
    @property
    def log_analyzer(self) -> Dict[str, Any]:
        """Get log analyzer configuration."""
        return self.get_section('log_analyzer')
    
    @property
    def network_monitor(self) -> Dict[str, Any]:
        """Get network monitor configuration."""
        return self.get_section('network_monitor')
    
    @property
    def ml_engine(self) -> Dict[str, Any]:
        """Get ML engine configuration."""
        return self.get_section('ml_engine')
    
    @property
    def alerting(self) -> Dict[str, Any]:
        """Get alerting configuration."""
        return self.get_section('alerting')
    
    @property
    def reporting(self) -> Dict[str, Any]:
        """Get reporting configuration."""
        return self.get_section('reporting')
    
    def reload(self) -> None:
        """Reload configuration from file."""
        self._load_config()


# Global settings instance
settings = Settings()
