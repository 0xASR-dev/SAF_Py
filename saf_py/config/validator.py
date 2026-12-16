"""
Configuration Validator for SAF-Py
=================================

Validates configuration using Pydantic models.
"""

from typing import Optional, List, Dict, Any
from pathlib import Path

try:
    from pydantic import BaseModel, Field, validator, ValidationError
    from pydantic_settings import BaseSettings
    PYDANTIC_AVAILABLE = True
except ImportError:
    PYDANTIC_AVAILABLE = False

from saf_py.core.logger import get_logger


logger = get_logger('saf_py.config')


if PYDANTIC_AVAILABLE:
    
    class ScannerConfig(BaseModel):
        """Scanner module configuration."""
        default_ports: str = Field(default="1-1000", description="Default port range")
        timeout: int = Field(default=30, ge=1, le=300)
        max_threads: int = Field(default=50, ge=1, le=200)
        
        @validator('default_ports')
        def validate_ports(cls, v):
            """Validate port range format."""
            for part in v.split(','):
                if '-' in part:
                    start, end = part.split('-')
                    if not (start.isdigit() and end.isdigit()):
                        raise ValueError(f"Invalid port range: {part}")
                    if int(start) > int(end):
                        raise ValueError(f"Invalid range: start > end in {part}")
                elif not part.isdigit():
                    raise ValueError(f"Invalid port: {part}")
            return v
    
    class LogAnalyzerConfig(BaseModel):
        """Log analyzer configuration."""
        failed_login_threshold: int = Field(default=5, ge=1, le=100)
        time_window_minutes: int = Field(default=10, ge=1, le=1440)
        max_lines: int = Field(default=100000, ge=100)
    
    class NetworkMonitorConfig(BaseModel):
        """Network monitor configuration."""
        capture_timeout: int = Field(default=60, ge=1, le=3600)
        packet_count: int = Field(default=1000, ge=10, le=100000)
    
    class MLEngineConfig(BaseModel):
        """ML engine configuration."""
        contamination: float = Field(default=0.1, ge=0.01, le=0.5)
        anomaly_threshold: float = Field(default=0.5, ge=0.1, le=0.99)
        n_estimators: int = Field(default=100, ge=10, le=1000)
    
    class AlertingConfig(BaseModel):
        """Alerting configuration."""
        console_output: bool = True
        log_to_file: bool = True
        alert_log_path: str = "data/alerts.log"
        min_severity: str = Field(default="INFO", pattern="^(INFO|LOW|MEDIUM|HIGH|CRITICAL)$")
    
    class ReportingConfig(BaseModel):
        """Reporting configuration."""
        formats: List[str] = Field(default=['json', 'html'])
        include_executive_summary: bool = True
        include_recommendations: bool = True
        
        @validator('formats')
        def validate_formats(cls, v):
            allowed = {'json', 'html', 'csv', 'pdf'}
            for fmt in v:
                if fmt not in allowed:
                    raise ValueError(f"Invalid format: {fmt}. Allowed: {allowed}")
            return v
    
    class EmailConfig(BaseModel):
        """Email configuration."""
        smtp_host: str = "smtp.gmail.com"
        smtp_port: int = Field(default=587, ge=1, le=65535)
        smtp_user: Optional[str] = None
        smtp_password: Optional[str] = None
        use_tls: bool = True
    
    class DatabaseConfig(BaseModel):
        """Database configuration."""
        url: str = "postgresql://postgres:password@localhost:5432/saf_py"
        pool_size: int = Field(default=10, ge=1, le=100)
        max_overflow: int = Field(default=20, ge=0, le=100)
    
    class SAFPyConfig(BaseModel):
        """Complete SAF-Py configuration."""
        general: Dict[str, Any] = Field(default_factory=dict)
        scanner: ScannerConfig = Field(default_factory=ScannerConfig)
        log_analyzer: LogAnalyzerConfig = Field(default_factory=LogAnalyzerConfig)
        network_monitor: NetworkMonitorConfig = Field(default_factory=NetworkMonitorConfig)
        ml_engine: MLEngineConfig = Field(default_factory=MLEngineConfig)
        alerting: AlertingConfig = Field(default_factory=AlertingConfig)
        reporting: ReportingConfig = Field(default_factory=ReportingConfig)
        email: EmailConfig = Field(default_factory=EmailConfig)
        database: DatabaseConfig = Field(default_factory=DatabaseConfig)


class ConfigValidator:
    """
    Configuration validator using Pydantic.
    """
    
    def __init__(self):
        """Initialize validator."""
        self._available = PYDANTIC_AVAILABLE
    
    @property
    def is_available(self) -> bool:
        """Check if Pydantic is available."""
        return self._available
    
    def validate(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate configuration dictionary.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            Validated configuration
            
        Raises:
            ValueError: If validation fails
        """
        if not self._available:
            logger.warning("Pydantic not available, skipping validation")
            return config
        
        try:
            validated = SAFPyConfig(**config)
            return validated.model_dump()
        except ValidationError as e:
            errors = []
            for error in e.errors():
                loc = ' -> '.join(str(l) for l in error['loc'])
                errors.append(f"{loc}: {error['msg']}")
            raise ValueError(f"Configuration validation failed:\n" + "\n".join(errors))
    
    def validate_scanner(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate scanner configuration."""
        if not self._available:
            return config
        
        validated = ScannerConfig(**config)
        return validated.model_dump()
    
    def validate_log_analyzer(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate log analyzer configuration."""
        if not self._available:
            return config
        
        validated = LogAnalyzerConfig(**config)
        return validated.model_dump()
    
    def validate_email(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate email configuration."""
        if not self._available:
            return config
        
        validated = EmailConfig(**config)
        return validated.model_dump()
    
    def get_default_config(self) -> Dict[str, Any]:
        """Get default validated configuration."""
        if not self._available:
            return {}
        
        return SAFPyConfig().model_dump()


# Global validator instance
config_validator = ConfigValidator()


def validate_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convenience function to validate configuration.
    
    Args:
        config: Configuration dictionary
        
    Returns:
        Validated configuration
    """
    return config_validator.validate(config)
