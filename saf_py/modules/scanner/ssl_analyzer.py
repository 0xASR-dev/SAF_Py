"""
SSL/TLS Analyzer for SAF-Py
===========================

Certificate and cipher suite analysis for HTTPS endpoints.
"""

import ipaddress
import ssl
import socket
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from saf_py.core.base_module import BaseModule
from saf_py.core.logger import get_logger

try:
    from OpenSSL import SSL, crypto
    OPENSSL_AVAILABLE = True
except ImportError:
    OPENSSL_AVAILABLE = False

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False


logger = get_logger('saf_py.ssl_analyzer')


class SSLAnalyzer(BaseModule):
    """
    SSL/TLS security analyzer.
    
    Analyzes certificates, cipher suites, and protocol versions.
    """
    
    # Weak cipher suites
    WEAK_CIPHERS = [
        'RC4', 'DES', 'MD5', '3DES', 'NULL',
        'EXPORT', 'anon', 'ADH', 'AECDH'
    ]
    
    # Deprecated protocols
    DEPRECATED_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1']
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize SSL analyzer."""
        super().__init__('ssl_analyzer', config)
        self.timeout = config.get('timeout', 10) if config else 10
    
    def run(
        self,
        host: str,
        port: int = 443,
        check_certificate: bool = True,
        check_ciphers: bool = True,
        check_protocols: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze SSL/TLS configuration of a host.
        
        Args:
            host: Target hostname
            port: Target port
            check_certificate: Check certificate validity
            check_ciphers: Check cipher suites
            check_protocols: Check protocol versions
            
        Returns:
            Analysis results
        """
        self.start()
        
        results = {
            'host': host,
            'port': port,
            'certificate': None,
            'cipher_info': None,
            'protocol': None,
            'findings': [],
            'is_secure': True
        }
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # Allow self-signed for analysis
            
            # Connect and get info
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    # Get protocol and cipher
                    results['protocol'] = ssock.version()
                    cipher = ssock.cipher()
                    results['cipher_info'] = {
                        'name': cipher[0],
                        'protocol': cipher[1],
                        'bits': cipher[2]
                    }
                    
                    # Get certificate
                    cert_der = ssock.getpeercert(binary_form=True)
                    
                    if check_certificate and cert_der:
                        results['certificate'] = self._analyze_certificate(cert_der, host)
                        
                        # Check for certificate issues
                        cert = results['certificate']
                        if cert.get('is_expired'):
                            results['findings'].append({
                                'title': 'Expired SSL Certificate',
                                'description': f"Certificate expired on {cert.get('not_after')}",
                                'severity': 'CRITICAL',
                                'category': 'ssl'
                            })
                            results['is_secure'] = False
                        
                        elif (cert.get('days_until_expiry') or 999) < 30:
                            results['findings'].append({
                                'title': 'SSL Certificate Expiring Soon',
                                'description': f"Certificate expires in {cert.get('days_until_expiry')} days",
                                'severity': 'HIGH',
                                'category': 'ssl'
                            })
                        
                        if cert.get('is_self_signed'):
                            results['findings'].append({
                                'title': 'Self-Signed Certificate',
                                'description': 'Certificate is self-signed and not trusted by browsers',
                                'severity': 'MEDIUM',
                                'category': 'ssl'
                            })
                        
                        if not cert.get('hostname_match'):
                            results['findings'].append({
                                'title': 'Certificate Hostname Mismatch',
                                'description': f"Certificate does not match hostname '{host}'",
                                'severity': 'HIGH',
                                'category': 'ssl'
                            })
                            results['is_secure'] = False
                        
                        if cert.get('key_bits', 2048) < 2048:
                            results['findings'].append({
                                'title': 'Weak RSA Key Size',
                                'description': f"RSA key size is only {cert.get('key_bits')} bits (minimum 2048 recommended)",
                                'severity': 'MEDIUM',
                                'category': 'ssl'
                            })
            
            # Check cipher strength
            if check_ciphers:
                cipher_name = results['cipher_info']['name']
                for weak in self.WEAK_CIPHERS:
                    if weak in cipher_name.upper():
                        results['findings'].append({
                            'title': 'Weak Cipher Suite',
                            'description': f"Using weak cipher: {cipher_name}",
                            'severity': 'HIGH',
                            'category': 'ssl'
                        })
                        results['is_secure'] = False
                        break
                
                if results['cipher_info']['bits'] < 128:
                    results['findings'].append({
                        'title': 'Low Encryption Strength',
                        'description': f"Cipher uses only {results['cipher_info']['bits']}-bit encryption",
                        'severity': 'HIGH',
                        'category': 'ssl'
                    })
                    results['is_secure'] = False
            
            # Check protocol version
            if check_protocols:
                protocol = results['protocol']
                if protocol and any(dep in protocol for dep in ['SSL', 'TLSv1.0', 'TLSv1.1']):
                    results['findings'].append({
                        'title': 'Deprecated Protocol Version',
                        'description': f"Using deprecated protocol: {protocol}",
                        'severity': 'HIGH' if 'SSL' in protocol else 'MEDIUM',
                        'category': 'ssl'
                    })
                    results['is_secure'] = False
            
            self.stop()
            return results
            
        except ssl.SSLError as e:
            results['error'] = f"SSL Error: {e}"
            results['is_secure'] = False
            return results
        
        except socket.error as e:
            results['error'] = f"Connection Error: {e}"
            return results
        
        except Exception as e:
            logger.error(f"SSL analysis failed: {e}")
            results['error'] = str(e)
            return results
    
    def _analyze_certificate(self, cert_der: bytes, host: str) -> Dict[str, Any]:
        """Analyze a DER-encoded certificate."""
        cert_info = {
            'subject': None,
            'issuer': None,
            'not_before': None,
            'not_after': None,
            'is_expired': False,
            'is_self_signed': False,
            'hostname_match': False,
            'days_until_expiry': None,
            'serial_number': None,
            'version': None,
            'key_bits': None
        }
        
        if CRYPTOGRAPHY_AVAILABLE:
            try:
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                
                cert_info['subject'] = cert.subject.rfc4514_string()
                cert_info['issuer'] = cert.issuer.rfc4514_string()
                not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
                cert_info['not_before'] = not_before.isoformat()
                cert_info['not_after'] = not_after.isoformat()
                cert_info['serial_number'] = str(cert.serial_number)
                cert_info['version'] = cert.version.name
                
                # Check expiry
                now = datetime.now(timezone.utc)
                cert_info['is_expired'] = now > not_after
                delta = not_after - now
                cert_info['days_until_expiry'] = delta.days
                
                # Check self-signed
                cert_info['is_self_signed'] = cert.subject == cert.issuer
                
                # Check hostname match
                try:
                    san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    dns_names = san_ext.value.get_values_for_type(x509.DNSName)
                    ip_names = san_ext.value.get_values_for_type(x509.IPAddress)
                    try:
                        host_ip = ipaddress.ip_address(host)
                    except ValueError:
                        host_ip = None
                    cert_info['hostname_match'] = (
                        host in dns_names
                        or (host_ip is not None and host_ip in ip_names)
                        or any(host.endswith(name.lstrip('*'))
                               for name in dns_names if name.startswith('*'))
                    )
                except x509.ExtensionNotFound:
                    # Check CN if no SAN
                    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                    if cn:
                        cn_value = cn[0].value
                        cert_info['hostname_match'] = host == cn_value or (
                            cn_value.startswith('*') and host.endswith(cn_value.lstrip('*'))
                        )
                
                # Get key size
                pub_key = cert.public_key()
                if hasattr(pub_key, 'key_size'):
                    cert_info['key_bits'] = pub_key.key_size
                
            except Exception as e:
                logger.error(f"Certificate parsing error: {e}")
        
        return cert_info
    
    def check_supported_protocols(self, host: str, port: int = 443) -> Dict[str, bool]:
        """
        Check which SSL/TLS protocols are supported.
        
        Args:
            host: Target hostname
            port: Target port
            
        Returns:
            Dict of protocol -> supported status
        """
        protocols = {}
        protocol_versions = [
            ('TLSv1.3', ssl.TLSVersion.TLSv1_3 if hasattr(ssl.TLSVersion, 'TLSv1_3') else None),
            ('TLSv1.2', ssl.TLSVersion.TLSv1_2),
            ('TLSv1.1', ssl.TLSVersion.TLSv1_1),
            ('TLSv1.0', ssl.TLSVersion.TLSv1),
        ]
        
        for name, version in protocol_versions:
            if version is None:
                continue
            
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.minimum_version = version
                context.maximum_version = version
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((host, port), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        protocols[name] = True
            except:
                protocols[name] = False
        
        return protocols
