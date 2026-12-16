"""
Network Traffic Analyzer Module for SAF-Py
==========================================

Analyzes network traffic for suspicious patterns and anomalies.
"""

import socket
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from collections import defaultdict
import struct

from saf_py.core.base_module import BaseModule, Finding
from saf_py.config.settings import Settings


# Suspicious ports commonly used by malware/backdoors
SUSPICIOUS_PORTS = {
    4444: 'Metasploit Default',
    5555: 'Android Debug Bridge / Backdoor',
    6666: 'IRC Backdoor',
    6667: 'IRC',
    6697: 'IRC SSL',
    31337: 'Back Orifice',
    12345: 'NetBus',
    27374: 'SubSeven',
    1234: 'Generic Backdoor',
    8888: 'Alternative HTTP / Backdoor',
    9999: 'Generic Backdoor',
    65535: 'High Port Abuse'
}

# Common protocols by port
PROTOCOL_MAP = {
    20: 'FTP-DATA',
    21: 'FTP',
    22: 'SSH',
    23: 'TELNET',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    443: 'HTTPS',
    993: 'IMAPS',
    995: 'POP3S',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    8080: 'HTTP-Proxy'
}


class TrafficAnalyzer(BaseModule):
    """
    Network traffic analyzer for security monitoring.
    
    Analyzes network connections and traffic patterns to detect
    suspicious activity. Uses socket-based analysis (no raw packet capture
    requirement for MVP).
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the traffic analyzer.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('traffic_analyzer', config)
        settings = Settings()
        
        self.suspicious_ports = self.config.get(
            'suspicious_ports',
            settings.get('network_monitor.suspicious_ports', list(SUSPICIOUS_PORTS.keys()))
        )
        
        self.connection_log: List[Dict[str, Any]] = []
        self.ip_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {'in': 0, 'out': 0})
        self.port_stats: Dict[int, int] = defaultdict(int)
    
    def run(
        self,
        target: Optional[str] = None,
        ports: Optional[List[int]] = None,
        analyze_connections: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze network activity.
        
        Args:
            target: Optional target to analyze connections to
            ports: Optional list of ports to monitor
            analyze_connections: Whether to analyze current connections
            
        Returns:
            Dictionary containing analysis results
        """
        self.start()
        
        findings = []
        
        # Analyze current network connections (simulated for MVP)
        if analyze_connections:
            conn_findings = self._analyze_connections()
            findings.extend(conn_findings)
        
        # Check for suspicious ports
        port_findings = self._check_suspicious_ports()
        findings.extend(port_findings)
        
        # Add findings to results
        for finding in findings:
            self.add_result(finding)
        
        self.stop()
        
        return {
            'total_findings': len(findings),
            'findings': findings,
            'ip_stats': dict(self.ip_stats),
            'port_stats': dict(self.port_stats),
            'summary': self.get_summary()
        }
    
    def _analyze_connections(self) -> List[Dict[str, Any]]:
        """
        Analyze current network connections.
        
        Returns:
            List of findings from connection analysis
        """
        findings = []
        
        # Get current connections using socket (cross-platform)
        try:
            # This is a simplified analysis - in production, you'd use
            # platform-specific tools or scapy
            connections = self._get_active_connections()
            
            for conn in connections:
                local_addr = conn.get('local_addr')
                remote_addr = conn.get('remote_addr')
                status = conn.get('status')
                
                if remote_addr:
                    remote_ip, remote_port = remote_addr
                    
                    # Check for suspicious ports
                    if remote_port in SUSPICIOUS_PORTS:
                        finding = Finding(
                            title='Suspicious Port Connection',
                            description=f'Connection to suspicious port {remote_port} ({SUSPICIOUS_PORTS[remote_port]})',
                            severity='HIGH',
                            category='network',
                            evidence=f'Connection to {remote_ip}:{remote_port}',
                            recommendation='Investigate this connection immediately',
                            metadata={
                                'remote_ip': remote_ip,
                                'remote_port': remote_port,
                                'status': status
                            }
                        )
                        findings.append(finding.to_dict())
                    
                    # Track IP stats
                    self.ip_stats[remote_ip]['out'] += 1
                    self.port_stats[remote_port] += 1
                
        except Exception as e:
            self.logger.warning(f"Could not analyze connections: {e}")
        
        return findings
    
    def _get_active_connections(self) -> List[Dict[str, Any]]:
        """
        Get list of active network connections.
        
        Returns:
            List of connection dictionaries
        """
        connections = []
        
        try:
            # Try to use psutil if available
            import psutil
            
            for conn in psutil.net_connections(kind='inet'):
                connection = {
                    'local_addr': conn.laddr if conn.laddr else None,
                    'remote_addr': conn.raddr if conn.raddr else None,
                    'status': conn.status,
                    'pid': conn.pid,
                    'family': 'IPv4' if conn.family == socket.AF_INET else 'IPv6'
                }
                connections.append(connection)
                
        except ImportError:
            self.logger.info("psutil not available, using basic connection analysis")
            # Fallback: just return empty list for MVP
            # In production, could parse netstat output
        except Exception as e:
            self.logger.warning(f"Error getting connections: {e}")
        
        return connections
    
    def _check_suspicious_ports(self) -> List[Dict[str, Any]]:
        """
        Check for listening on suspicious ports.
        
        Returns:
            List of findings for suspicious port listeners
        """
        findings = []
        
        for port, description in SUSPICIOUS_PORTS.items():
            if self._is_port_listening(port):
                finding = Finding(
                    title='Suspicious Port Listening',
                    description=f'Port {port} ({description}) is listening locally',
                    severity='CRITICAL',
                    category='backdoor',
                    evidence=f'Listening on port {port}',
                    recommendation='Identify and terminate the process using this port',
                    metadata={'port': port, 'description': description}
                )
                findings.append(finding.to_dict())
        
        return findings
    
    def _is_port_listening(self, port: int) -> bool:
        """
        Check if a port is listening locally.
        
        Args:
            port: Port number to check
            
        Returns:
            True if port is listening
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            return result == 0
        except:
            return False
    
    def analyze_packet_data(self, packet_data: bytes) -> Dict[str, Any]:
        """
        Analyze raw packet data (simplified).
        
        Args:
            packet_data: Raw packet bytes
            
        Returns:
            Parsed packet information
        """
        result = {'raw_length': len(packet_data)}
        
        if len(packet_data) < 20:
            return result
        
        try:
            # Parse IP header (simplified)
            version_ihl = packet_data[0]
            version = version_ihl >> 4
            ihl = (version_ihl & 0x0F) * 4
            
            if version == 4:
                result['version'] = 'IPv4'
                result['src_ip'] = socket.inet_ntoa(packet_data[12:16])
                result['dst_ip'] = socket.inet_ntoa(packet_data[16:20])
                result['protocol'] = packet_data[9]
                
                # Parse TCP/UDP header if present
                if len(packet_data) > ihl + 4:
                    src_port = struct.unpack('!H', packet_data[ihl:ihl+2])[0]
                    dst_port = struct.unpack('!H', packet_data[ihl+2:ihl+4])[0]
                    result['src_port'] = src_port
                    result['dst_port'] = dst_port
                    
        except Exception as e:
            self.logger.debug(f"Packet parsing error: {e}")
        
        return result
    
    def check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Check IP reputation (placeholder for MVP).
        
        Args:
            ip: IP address to check
            
        Returns:
            Reputation information
        """
        # In production, this would query threat intelligence APIs
        # For MVP, just return placeholder
        return {
            'ip': ip,
            'reputation': 'unknown',
            'note': 'IP reputation checking requires external API integration'
        }
    
    def get_port_info(self, port: int) -> str:
        """
        Get protocol/service name for a port.
        
        Args:
            port: Port number
            
        Returns:
            Protocol/service name
        """
        if port in SUSPICIOUS_PORTS:
            return f"{SUSPICIOUS_PORTS[port]} (SUSPICIOUS)"
        return PROTOCOL_MAP.get(port, 'unknown')
