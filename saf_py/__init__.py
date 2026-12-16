"""
SAF-Py: Security Automation Framework using Python
===================================================

A modular security automation framework for vulnerability scanning,
log analysis, network monitoring, and ML-driven anomaly detection.
"""

__version__ = "1.0.0"
__author__ = "SAF-Py Team"

from saf_py.core.logger import get_logger
from saf_py.config.settings import Settings

__all__ = ['get_logger', 'Settings']
