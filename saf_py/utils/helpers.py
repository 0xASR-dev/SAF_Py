"""
Helper Utilities for SAF-Py
===========================

Common utility functions used across the framework.
"""

import ipaddress
import re
import socket
from datetime import datetime
from pathlib import Path
from typing import List, Tuple, Optional


PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Defaults used when config.yaml has no `api:` section
DEFAULT_ALLOWED_LOG_DIRS = ['data/sample_logs', 'data/logs']
DEFAULT_ALLOWED_SCAN_NETWORKS = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']


def validate_ip(ip: str) -> bool:
    """
    Validate an IP address.
    
    Args:
        ip: IP address string to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        # Try IPv6
        try:
            socket.inet_pton(socket.AF_INET6, ip)
            return True
        except socket.error:
            return False


def validate_hostname(hostname: str) -> bool:
    """
    Validate a hostname.
    
    Args:
        hostname: Hostname string to validate
        
    Returns:
        True if valid, False otherwise
    """
    if len(hostname) > 255:
        return False
    if hostname[-1] == ".":
        hostname = hostname[:-1]
    allowed = re.compile(r"(?!-)[A-Z\d-]{1,63}(?<!-)$", re.IGNORECASE)
    return all(allowed.match(x) for x in hostname.split("."))


def validate_port_range(port_range: str) -> bool:
    """
    Validate a port range string (e.g., '1-1000' or '80,443,8080').
    
    Args:
        port_range: Port range string
        
    Returns:
        True if valid, False otherwise
    """
    try:
        parse_port_range(port_range)
        return True
    except ValueError:
        return False


def parse_port_range(port_range: str) -> List[int]:
    """
    Parse a port range string into a list of ports.
    
    Args:
        port_range: Port range (e.g., '1-100', '80,443,8080', '1-100,443')
        
    Returns:
        List of port numbers
        
    Raises:
        ValueError: If port range is invalid
    """
    ports = set()
    
    for part in port_range.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            start_port = int(start.strip())
            end_port = int(end.strip())
            
            if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                raise ValueError(f"Ports must be between 1 and 65535: {part}")
            if start_port > end_port:
                raise ValueError(f"Invalid range: {part}")
            
            ports.update(range(start_port, end_port + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"Port must be between 1 and 65535: {port}")
            ports.add(port)
    
    return sorted(ports)


def get_timestamp(format_string: str = '%Y-%m-%d %H:%M:%S') -> str:
    """
    Get current timestamp as formatted string.
    
    Args:
        format_string: strftime format string
        
    Returns:
        Formatted timestamp string
    """
    return datetime.now().strftime(format_string)


def get_iso_timestamp() -> str:
    """Get current timestamp in ISO format."""
    return datetime.now().isoformat()


def ensure_directory(path: str) -> Path:
    """
    Ensure a directory exists, creating it if necessary.
    
    Args:
        path: Directory path
        
    Returns:
        Path object for the directory
    """
    dir_path = Path(path)
    dir_path.mkdir(parents=True, exist_ok=True)
    return dir_path


def format_bytes(size: int) -> str:
    """
    Format byte size to human-readable string.
    
    Args:
        size: Size in bytes
        
    Returns:
        Human-readable size string
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024:
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} PB"


def format_duration(seconds: float) -> str:
    """
    Format duration in seconds to human-readable string.
    
    Args:
        seconds: Duration in seconds
        
    Returns:
        Human-readable duration string
    """
    if seconds < 60:
        return f"{seconds:.2f}s"
    elif seconds < 3600:
        minutes = seconds // 60
        secs = seconds % 60
        return f"{int(minutes)}m {secs:.0f}s"
    else:
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        return f"{int(hours)}h {int(minutes)}m"


def sanitize_filename(filename: str) -> str:
    """
    Sanitize a string to be safe for use as a filename.
    
    Args:
        filename: Input filename
        
    Returns:
        Sanitized filename
    """
    # Remove or replace unsafe characters
    unsafe_chars = '<>:"/\\|?*'
    for char in unsafe_chars:
        filename = filename.replace(char, '_')
    return filename.strip()


def resolve_hostname(hostname: str) -> Optional[str]:
    """
    Resolve a hostname to an IP address.
    
    Args:
        hostname: Hostname to resolve
        
    Returns:
        IP address string or None if resolution fails
    """
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def check_log_path(path: str, allowed_dirs: Optional[List[str]] = None) -> str:
    """
    Resolve a log file path and require it to sit inside an allowed folder.

    Relative paths (in the path and in allowed_dirs) are taken from the
    project root. Symlinks and '..' are resolved before the check.

    Returns:
        The resolved absolute path as a string

    Raises:
        ValueError: if the path is outside every allowed folder
    """
    dirs = allowed_dirs or DEFAULT_ALLOWED_LOG_DIRS
    allowed = [(PROJECT_ROOT / d).resolve() for d in dirs]
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    resolved = candidate.resolve()
    if not any(resolved.is_relative_to(d) for d in allowed):
        raise ValueError(f"Log file must be inside one of: {', '.join(dirs)}")
    return str(resolved)


def check_scan_host(target: str, allowed_networks: Optional[List[str]] = None) -> str:
    """
    Require a scan target (IP or hostname) to resolve into an allowed network.

    Raises:
        ValueError: if the target cannot be resolved or is outside the networks
    """
    networks = allowed_networks or DEFAULT_ALLOWED_SCAN_NETWORKS
    # ponytail: the scanner resolves the hostname again later (DNS-rebinding window);
    # scan the IP returned here if untrusted DNS ever matters.
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(target))
    except (OSError, UnicodeError, ValueError):
        raise ValueError(f"Cannot resolve target: {target}")
    if not any(ip in ipaddress.ip_network(n) for n in networks):
        raise ValueError(f"Target {target} ({ip}) is not in an allowed network: {', '.join(networks)}")
    return target


# Risk score: the worst severity picks a band (matching risk_level thresholds);
# each further finding adds a little, but never enough to reach the next band.
_RISK_BANDS = {           # severity: (band floor, band ceiling)
    'CRITICAL': (8.5, 10.0),
    'HIGH': (6.5, 7.9),
    'MEDIUM': (4.5, 5.9),
    'LOW': (2.5, 3.9),
}
_RISK_EXTRA = {'CRITICAL': 0.5, 'HIGH': 0.3, 'MEDIUM': 0.1, 'LOW': 0.05}


def risk_score(severity_counts: dict) -> float:
    """
    0-10 risk score from finding counts per severity.

    One CRITICAL scores 8.5, one HIGH 6.5, one MEDIUM 4.5, one LOW 2.5;
    INFO-only results (e.g. open ports) score 0. Extra findings raise the
    score inside the worst severity's band only.
    """
    c = {k.upper(): v for k, v in severity_counts.items()}
    worst = next((s for s in _RISK_BANDS if c.get(s, 0) > 0), None)
    if worst is None:
        return 0.0
    floor, ceiling = _RISK_BANDS[worst]
    extra = sum(c.get(s, 0) * w for s, w in _RISK_EXTRA.items()) - _RISK_EXTRA[worst]
    return round(min(floor + extra, ceiling), 1)


def risk_level(score: float) -> str:
    """Risk level label for a 0-10 score."""
    if score >= 8:
        return 'CRITICAL'
    if score >= 6:
        return 'HIGH'
    if score >= 4:
        return 'MEDIUM'
    if score >= 2:
        return 'LOW'
    return 'MINIMAL'
