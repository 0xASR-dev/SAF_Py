"""
Port Scanner Module for SAF-Py
==============================

Provides network port scanning and service detection capabilities.
"""

import socket
from typing import Any, Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from saf_py.core.base_module import BaseModule, Finding
from saf_py.config.settings import Settings
from saf_py.utils.helpers import validate_ip, parse_port_range, resolve_hostname


# Common service ports mapping
COMMON_SERVICES = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    111: 'RPC',
    135: 'MSRPC',
    139: 'NetBIOS',
    143: 'IMAP',
    443: 'HTTPS',
    445: 'SMB',
    993: 'IMAPS',
    995: 'POP3S',
    1433: 'MSSQL',
    1521: 'Oracle',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    5900: 'VNC',
    6379: 'Redis',
    8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt',
    27017: 'MongoDB',
}


class PortScanner(BaseModule):
    """
    Port Scanner for network reconnaissance.
    
    Scans target hosts for open ports and identifies running services.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None, cancel_check=None):
        """
        Initialize the port scanner.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('port_scanner', config)
        settings = Settings()
        self.default_ports = self.config.get('default_ports', settings.get('scanner.default_ports', '1-1000'))
        self.timeout = self.config.get('timeout', settings.get('scanner.timeout', 2))
        self.max_threads = self.config.get('max_threads', settings.get('scanner.max_threads', 50))
        self.cancel_check = cancel_check
    
    def run(
        self,
        target: str,
        ports: Optional[str] = None,
        timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Scan a target for open ports.
        
        Args:
            target: Target IP address or hostname
            ports: Port range to scan (e.g., '1-1000', '80,443,8080')
            timeout: Connection timeout in seconds
            
        Returns:
            Dictionary containing scan results
        """
        self.start()
        
        # Resolve hostname if needed
        if not validate_ip(target):
            resolved_ip = resolve_hostname(target)
            if resolved_ip:
                self.logger.info(f"Resolved {target} to {resolved_ip}")
                scan_target = resolved_ip
                hostname = target
            else:
                self.logger.error(f"Could not resolve hostname: {target}")
                self.stop()
                return {'error': f"Could not resolve hostname: {target}"}
        else:
            scan_target = target
            hostname = None
        
        # Parse port range
        port_range = ports or self.default_ports
        try:
            port_list = parse_port_range(port_range)
        except ValueError as e:
            self.logger.error(f"Invalid port range: {e}")
            self.stop()
            return {'error': str(e)}
        
        scan_timeout = timeout or self.timeout
        
        self.logger.info(f"Scanning {target} ({len(port_list)} ports)")
        
        # Perform scan
        open_ports = self._scan_ports(scan_target, port_list, scan_timeout)
        
        # Detect services
        for port_info in open_ports:
            service = self._detect_service(port_info['port'])
            port_info['service'] = service
            
            # Add as finding
            finding = Finding(
                title=f"Open Port: {port_info['port']}",
                description=f"Port {port_info['port']} ({service}) is open on {target}",
                severity='INFO',
                category='network',
                metadata={'port': port_info['port'], 'service': service}
            )
            self.add_result(finding.to_dict())
        
        self.stop()
        
        return {
            'target': target,
            'ip': scan_target,
            'hostname': hostname,
            'ports_scanned': len(port_list),
            'open_ports': open_ports,
            'summary': self.get_summary()
        }
    
    def _scan_ports(
        self,
        target: str,
        ports: List[int],
        timeout: float
    ) -> List[Dict[str, Any]]:
        """
        Scan multiple ports using thread pool.
        
        Args:
            target: Target IP address
            ports: List of ports to scan
            timeout: Connection timeout
            
        Returns:
            List of open port information
        """
        open_ports = []
        executor = ThreadPoolExecutor(max_workers=self.max_threads)
        futures = {}

        try:
            for port in ports:
                if self.cancel_check and self.cancel_check():
                    break
                futures[executor.submit(self._check_port, target, port, timeout)] = port

            for future in as_completed(futures):
                if self.cancel_check and self.cancel_check():
                    break
                port = futures[future]
                try:
                    is_open, banner = future.result()
                    if is_open:
                        open_ports.append({
                            'port': port,
                            'state': 'open',
                            'banner': banner
                        })
                except Exception as e:
                    self.logger.debug(f"Error scanning port {port}: {e}")
        finally:
            if self.cancel_check and self.cancel_check():
                for future in futures:
                    future.cancel()
            executor.shutdown(wait=False, cancel_futures=True)

        return sorted(open_ports, key=lambda x: x['port'])
    
    def _check_port(
        self,
        target: str,
        port: int,
        timeout: float
    ) -> tuple:
        """
        Check if a single port is open.
        
        Args:
            target: Target IP
            port: Port number
            timeout: Connection timeout
            
        Returns:
            Tuple of (is_open, banner)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))
            
            banner = None
            if result == 0:
                # Try to grab banner
                try:
                    sock.settimeout(1)
                    sock.send(b'\r\n')
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                except:
                    pass
                
                sock.close()
                return True, banner
            
            sock.close()
            return False, None
            
        except Exception:
            return False, None
    
    def _detect_service(self, port: int) -> str:
        """
        Detect service name based on port number.
        
        Args:
            port: Port number
            
        Returns:
            Service name
        """
        return COMMON_SERVICES.get(port, 'unknown')
    
    def quick_scan(self, target: str) -> Dict[str, Any]:
        """
        Perform a quick scan of common ports.
        
        Args:
            target: Target IP or hostname
            
        Returns:
            Scan results for common ports only
        """
        common_ports = ','.join(str(p) for p in COMMON_SERVICES.keys())
        return self.run(target, ports=common_ports)


class ServiceScanner(BaseModule):
    """
    Service version detection scanner.
    
    Attempts to identify service versions on open ports.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the service scanner."""
        super().__init__('service_scanner', config)
        self.timeout = self.config.get('timeout', 3)
    
    def run(
        self,
        target: str,
        ports: List[int]
    ) -> Dict[str, Any]:
        """
        Scan for service versions on specified ports.
        
        Args:
            target: Target IP address
            ports: List of ports to probe
            
        Returns:
            Dictionary containing service information
        """
        self.start()
        
        services = []
        for port in ports:
            service_info = self._probe_service(target, port)
            if service_info:
                services.append(service_info)
                self.add_result(service_info)
        
        self.stop()
        
        return {
            'target': target,
            'services': services,
            'summary': self.get_summary()
        }
    
    def _probe_service(self, target: str, port: int) -> Optional[Dict[str, Any]]:
        """
        Probe a port for service information.
        
        Args:
            target: Target IP
            port: Port number
            
        Returns:
            Service information dictionary or None
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target, port))
            
            # Send probe and receive response
            probes = [
                b'\r\n',
                b'GET / HTTP/1.0\r\n\r\n',
                b'HELP\r\n',
            ]
            
            banner = None
            for probe in probes:
                try:
                    sock.send(probe)
                    response = sock.recv(4096)
                    if response:
                        banner = response.decode('utf-8', errors='ignore').strip()
                        break
                except:
                    continue
            
            sock.close()
            
            return {
                'port': port,
                'service': COMMON_SERVICES.get(port, 'unknown'),
                'banner': banner,
                'version': self._parse_version(banner) if banner else None
            }
            
        except Exception as e:
            self.logger.debug(f"Could not probe {target}:{port}: {e}")
            return None
    
    def _parse_version(self, banner: str) -> Optional[str]:
        """
        Extract version information from banner.
        
        Args:
            banner: Service banner
            
        Returns:
            Version string or None
        """
        if not banner:
            return None
        
        # Simple version extraction patterns
        import re
        patterns = [
            r'(\d+\.\d+\.\d+)',  # x.x.x
            r'(\d+\.\d+)',       # x.x
            r'version[:\s]+(\S+)',  # version: xxx
        ]
        
        for pattern in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
