"""
CVE Lookup Module for SAF-Py
============================

Integration with NVD (National Vulnerability Database) for CVE lookups.
"""

import os
import json
from datetime import datetime
from typing import Optional, List, Dict, Any
import requests

from saf_py.core.logger import get_logger

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


logger = get_logger('saf_py.cve')


# NVD API endpoints
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class CVELookup:
    """
    CVE lookup using NVD API.
    
    Provides vulnerability information from the National Vulnerability Database.
    """
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize CVE lookup.
        
        Args:
            api_key: NVD API key (optional, increases rate limits)
        """
        self.api_key = api_key or os.getenv('NVD_API_KEY')
        self.base_url = NVD_API_BASE
        self._cache: Dict[str, Dict] = {}
    
    def search_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """
        Search for a specific CVE by ID.
        
        Args:
            cve_id: CVE identifier (e.g., CVE-2021-44228)
            
        Returns:
            CVE details dictionary or None if not found
        """
        # Check cache first
        if cve_id in self._cache:
            return self._cache[cve_id]
        
        try:
            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key
            
            response = requests.get(
                self.base_url,
                params={'cveId': cve_id},
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                
                if vulnerabilities:
                    cve_data = self._parse_cve(vulnerabilities[0])
                    self._cache[cve_id] = cve_data
                    return cve_data
            
            return None
            
        except Exception as e:
            logger.error(f"CVE lookup failed for {cve_id}: {e}")
            return None
    
    def search_by_keyword(
        self,
        keyword: str,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Search CVEs by keyword.
        
        Args:
            keyword: Search keyword (e.g., "apache", "log4j")
            limit: Maximum results to return
            
        Returns:
            List of matching CVE entries
        """
        try:
            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key
            
            response = requests.get(
                self.base_url,
                params={
                    'keywordSearch': keyword,
                    'resultsPerPage': limit
                },
                headers=headers,
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                return [self._parse_cve(v) for v in vulnerabilities]
            
            return []
            
        except Exception as e:
            logger.error(f"CVE keyword search failed for '{keyword}': {e}")
            return []
    
    def search_by_cpe(
        self,
        cpe_name: str,
        limit: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Search CVEs by CPE (Common Platform Enumeration).
        
        Args:
            cpe_name: CPE name (e.g., "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")
            limit: Maximum results
            
        Returns:
            List of matching CVE entries
        """
        try:
            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key
            
            response = requests.get(
                self.base_url,
                params={
                    'cpeName': cpe_name,
                    'resultsPerPage': limit
                },
                headers=headers,
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                return [self._parse_cve(v) for v in vulnerabilities]
            
            return []
            
        except Exception as e:
            logger.error(f"CVE CPE search failed for '{cpe_name}': {e}")
            return []
    
    def _parse_cve(self, cve_entry: Dict) -> Dict[str, Any]:
        """
        Parse NVD CVE entry into simplified format.
        
        Args:
            cve_entry: Raw NVD CVE entry
            
        Returns:
            Simplified CVE dictionary
        """
        cve = cve_entry.get('cve', {})
        
        # Get CVE ID
        cve_id = cve.get('id', 'Unknown')
        
        # Get description
        descriptions = cve.get('descriptions', [])
        description = next(
            (d.get('value', '') for d in descriptions if d.get('lang') == 'en'),
            descriptions[0].get('value', '') if descriptions else ''
        )
        
        # Get CVSS scores
        metrics = cve.get('metrics', {})
        cvss_v3 = None
        cvss_v2 = None
        severity = 'UNKNOWN'
        
        if 'cvssMetricV31' in metrics:
            cvss_data = metrics['cvssMetricV31'][0]['cvssData']
            cvss_v3 = cvss_data.get('baseScore')
            severity = cvss_data.get('baseSeverity', 'UNKNOWN')
        elif 'cvssMetricV30' in metrics:
            cvss_data = metrics['cvssMetricV30'][0]['cvssData']
            cvss_v3 = cvss_data.get('baseScore')
            severity = cvss_data.get('baseSeverity', 'UNKNOWN')
        
        if 'cvssMetricV2' in metrics:
            cvss_v2 = metrics['cvssMetricV2'][0]['cvssData'].get('baseScore')
        
        # Get references
        references = [
            ref.get('url', '') for ref in cve.get('references', [])
        ][:5]  # Limit to 5 references
        
        # Get published date
        published = cve.get('published', '')
        
        # Get CWE
        weaknesses = cve.get('weaknesses', [])
        cwes = []
        for weakness in weaknesses:
            for desc in weakness.get('description', []):
                if desc.get('value', '').startswith('CWE-'):
                    cwes.append(desc['value'])
        
        return {
            'cve_id': cve_id,
            'description': description,
            'cvss_v3': cvss_v3,
            'cvss_v2': cvss_v2,
            'severity': severity,
            'published': published,
            'cwes': cwes,
            'references': references
        }
    
    def get_severity_from_cvss(self, cvss_score: float) -> str:
        """
        Get severity level from CVSS score.
        
        Args:
            cvss_score: CVSS v3 score
            
        Returns:
            Severity string
        """
        if cvss_score >= 9.0:
            return 'CRITICAL'
        elif cvss_score >= 7.0:
            return 'HIGH'
        elif cvss_score >= 4.0:
            return 'MEDIUM'
        elif cvss_score >= 0.1:
            return 'LOW'
        else:
            return 'INFO'


# Service to CVE mapping (common vulnerabilities)
SERVICE_CVE_MAP = {
    'SSH': [
        {'cve_id': 'CVE-2018-10933', 'description': 'libssh authentication bypass', 'cvss': 9.1},
        {'cve_id': 'CVE-2016-20012', 'description': 'OpenSSH username enumeration', 'cvss': 5.3},
    ],
    'Apache': [
        {'cve_id': 'CVE-2021-41773', 'description': 'Apache HTTP Server path traversal', 'cvss': 7.5},
        {'cve_id': 'CVE-2021-42013', 'description': 'Apache HTTP Server path traversal (incomplete fix)', 'cvss': 9.8},
    ],
    'Nginx': [
        {'cve_id': 'CVE-2021-23017', 'description': 'Nginx DNS resolver off-by-one heap write', 'cvss': 7.7},
    ],
    'MySQL': [
        {'cve_id': 'CVE-2012-2122', 'description': 'MySQL authentication bypass', 'cvss': 5.1},
    ],
    'Redis': [
        {'cve_id': 'CVE-2022-0543', 'description': 'Redis Lua sandbox escape', 'cvss': 10.0},
    ],
    'Log4j': [
        {'cve_id': 'CVE-2021-44228', 'description': 'Log4Shell RCE vulnerability', 'cvss': 10.0},
        {'cve_id': 'CVE-2021-45046', 'description': 'Log4j incomplete fix', 'cvss': 9.0},
    ],
}


def lookup_service_cves(service_name: str) -> List[Dict[str, Any]]:
    """
    Lookup common CVEs for a service.
    
    Args:
        service_name: Service name (e.g., "SSH", "Apache")
        
    Returns:
        List of known CVEs for the service
    """
    return SERVICE_CVE_MAP.get(service_name, [])


# Global CVE lookup instance
cve_lookup = CVELookup()
