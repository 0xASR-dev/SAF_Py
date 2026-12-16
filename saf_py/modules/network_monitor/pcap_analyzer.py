"""
PCAP File Analyzer for SAF-Py
=============================

Analyze packet capture files for security analysis.
"""

import os
from datetime import datetime
from typing import Optional, List, Dict, Any
from pathlib import Path
from collections import defaultdict

from saf_py.core.base_module import BaseModule
from saf_py.core.logger import get_logger

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False


logger = get_logger('saf_py.pcap_analyzer')


class PcapAnalyzer(BaseModule):
    """
    PCAP file analyzer for network traffic analysis.
    
    Parses .pcap and .pcapng files to extract security-relevant information.
    """
    
    # Suspicious ports to flag
    SUSPICIOUS_PORTS = {
        4444: 'Metasploit default',
        5555: 'Android ADB',
        6666: 'IRC backdoor',
        6667: 'IRC',
        31337: 'Back Orifice',
        12345: 'NetBus',
        1234: 'Generic backdoor',
    }
    
    # Suspicious protocols
    SUSPICIOUS_PROTOCOLS = ['TELNET', 'FTP']
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize PCAP analyzer."""
        super().__init__('pcap_analyzer', config)
        
        if not PYSHARK_AVAILABLE:
            logger.warning("pyshark not available, PCAP analysis limited")
    
    def run(
        self,
        pcap_path: str,
        max_packets: int = 10000,
        analyze_dns: bool = True,
        analyze_http: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze a PCAP file.
        
        Args:
            pcap_path: Path to PCAP file
            max_packets: Maximum packets to analyze
            analyze_dns: Analyze DNS requests
            analyze_http: Analyze HTTP traffic
            
        Returns:
            Analysis results dictionary
        """
        self.start()
        
        # Validate file
        path = Path(pcap_path)
        if not path.exists():
            return {'error': f"File not found: {pcap_path}"}
        
        if not PYSHARK_AVAILABLE:
            return {'error': "pyshark not available. Install with: pip install pyshark"}
        
        try:
            results = {
                'file': str(path),
                'file_size': path.stat().st_size,
                'packets_analyzed': 0,
                'unique_ips': set(),
                'protocols': defaultdict(int),
                'suspicious_connections': [],
                'dns_queries': [],
                'http_requests': [],
                'findings': []
            }
            
            # Open capture file
            cap = pyshark.FileCapture(
                str(path),
                keep_packets=False
            )
            
            packet_count = 0
            
            for packet in cap:
                if packet_count >= max_packets:
                    break
                
                packet_count += 1
                
                # Extract IP info
                if hasattr(packet, 'ip'):
                    results['unique_ips'].add(packet.ip.src)
                    results['unique_ips'].add(packet.ip.dst)
                
                # Track protocols
                for layer in packet.layers:
                    results['protocols'][layer.layer_name.upper()] += 1
                
                # Check for suspicious ports
                if hasattr(packet, 'tcp'):
                    src_port = int(packet.tcp.srcport)
                    dst_port = int(packet.tcp.dstport)
                    
                    for port in [src_port, dst_port]:
                        if port in self.SUSPICIOUS_PORTS:
                            results['suspicious_connections'].append({
                                'src': f"{packet.ip.src}:{src_port}" if hasattr(packet, 'ip') else f"?:{src_port}",
                                'dst': f"{packet.ip.dst}:{dst_port}" if hasattr(packet, 'ip') else f"?:{dst_port}",
                                'reason': self.SUSPICIOUS_PORTS[port],
                                'port': port
                            })
                
                # Analyze DNS
                if analyze_dns and hasattr(packet, 'dns'):
                    if hasattr(packet.dns, 'qry_name'):
                        results['dns_queries'].append(packet.dns.qry_name)
                
                # Analyze HTTP
                if analyze_http and hasattr(packet, 'http'):
                    if hasattr(packet.http, 'request_uri'):
                        results['http_requests'].append({
                            'method': getattr(packet.http, 'request_method', 'UNKNOWN'),
                            'uri': packet.http.request_uri,
                            'host': getattr(packet.http, 'host', 'unknown')
                        })
                
                # Check for unencrypted protocols
                if hasattr(packet, 'telnet'):
                    results['findings'].append({
                        'title': 'Unencrypted Telnet Traffic',
                        'description': 'Telnet protocol detected - credentials may be transmitted in plaintext',
                        'severity': 'HIGH',
                        'category': 'network'
                    })
                
                if hasattr(packet, 'ftp'):
                    results['findings'].append({
                        'title': 'Unencrypted FTP Traffic',
                        'description': 'FTP protocol detected - credentials may be transmitted in plaintext',
                        'severity': 'MEDIUM',
                        'category': 'network'
                    })
            
            cap.close()
            
            results['packets_analyzed'] = packet_count
            results['unique_ips'] = list(results['unique_ips'])
            results['protocols'] = dict(results['protocols'])
            
            # Generate findings for suspicious connections
            seen_ports = set()
            for conn in results['suspicious_connections'][:10]:  # Limit findings
                if conn['port'] not in seen_ports:
                    results['findings'].append({
                        'title': f"Suspicious Port Activity: {conn['port']}",
                        'description': f"Connection detected on port {conn['port']} ({conn['reason']})",
                        'severity': 'HIGH',
                        'category': 'network',
                        'evidence': f"{conn['src']} -> {conn['dst']}"
                    })
                    seen_ports.add(conn['port'])
            
            self.stop()
            return results
            
        except Exception as e:
            logger.error(f"PCAP analysis failed: {e}")
            return {'error': str(e)}
    
    def get_conversation_stats(self, pcap_path: str) -> Dict[str, Any]:
        """
        Get conversation statistics from PCAP.
        
        Args:
            pcap_path: Path to PCAP file
            
        Returns:
            Conversation statistics
        """
        if not PYSHARK_AVAILABLE:
            return {'error': "pyshark not available"}
        
        conversations = defaultdict(lambda: {'packets': 0, 'bytes': 0})
        
        try:
            cap = pyshark.FileCapture(str(pcap_path), keep_packets=False)
            
            for packet in cap:
                if hasattr(packet, 'ip'):
                    # Create conversation key
                    ips = sorted([packet.ip.src, packet.ip.dst])
                    key = f"{ips[0]} <-> {ips[1]}"
                    
                    conversations[key]['packets'] += 1
                    if hasattr(packet, 'length'):
                        conversations[key]['bytes'] += int(packet.length)
            
            cap.close()
            
            # Sort by packet count
            sorted_convs = sorted(
                conversations.items(),
                key=lambda x: x[1]['packets'],
                reverse=True
            )[:20]  # Top 20
            
            return {
                'total_conversations': len(conversations),
                'top_conversations': [
                    {'endpoints': k, **v}
                    for k, v in sorted_convs
                ]
            }
            
        except Exception as e:
            return {'error': str(e)}
