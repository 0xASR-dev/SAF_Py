"""
CVE Lookup Module for SAF-Py
============================

Integration with NVD (National Vulnerability Database) for CVE lookups.
"""

import os
import json
import threading
import time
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
    
    def __init__(self, api_key: Optional[str] = None, min_interval: Optional[float] = None):
        """
        Initialize CVE lookup.
        
        Args:
            api_key: NVD API key (optional, increases rate limits)
            min_interval: Seconds between NVD requests. Defaults to the NVD public
                limits: 5 requests / 30 s without a key, 50 / 30 s with one.
        """
        self.api_key = api_key or os.getenv('NVD_API_KEY')
        self.base_url = NVD_API_BASE
        self._cache: Dict[str, Any] = {}
        self.min_interval = min_interval if min_interval is not None else (0.6 if self.api_key else 6.0)
        # ponytail: one process-wide throttle; a shared limiter is needed if several API workers run
        self._lock = threading.Lock()
        self._last_request = 0.0
    
    def _get(self, params: Dict[str, Any], timeout: int = 15):
        """GET the NVD API, spacing requests to stay under its rate limit."""
        with self._lock:
            wait = self.min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()
        headers = {'apiKey': self.api_key} if self.api_key else {}
        return requests.get(self.base_url, params=params, headers=headers, timeout=timeout)
    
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
        cpe_match: str,
        limit: int = 2000
    ) -> Optional[List[Dict[str, Any]]]:
        """
        Find CVEs affecting a product version.
        
        Uses NVD's virtualMatchString, so a partial CPE such as
        "cpe:2.3:a:openbsd:openssh:8.9" also matches CVEs declared with
        version ranges. Rejected CVEs are excluded, and so are CVEs whose only
        match for this product is an unbounded "all versions" entry (old NVD
        records that otherwise flood every version with 1999-era CVEs).
        
        Args:
            cpe_match: CPE match string (vendor, product and version)
            limit: Maximum results
            
        Returns:
            List of CVE entries ([] if none), or None if the NVD was unavailable
        """
        if cpe_match in self._cache:
            return self._cache[cpe_match]
        try:
            response = self._get({
                'virtualMatchString': cpe_match,
                'resultsPerPage': limit,
                'noRejected': '',
            })
            if response.status_code != 200:
                logger.warning(f"NVD returned HTTP {response.status_code} for {cpe_match}")
                return None
            parsed = [self._parse_cve(v) for v in response.json().get('vulnerabilities', [])]
            results = [c for c in parsed if self._is_version_specific(c, cpe_match)]
            self._cache[cpe_match] = results
            return results
        except Exception as e:
            logger.error(f"CVE CPE search failed for '{cpe_match}': {e}")
            return None
    
    @staticmethod
    def _is_version_specific(cve: Dict[str, Any], cpe_match: str) -> bool:
        """True if the CVE names a version range or the exact version for this product."""
        fields = cpe_match.split(':')
        prefix, version = ':'.join(fields[:5]) + ':', fields[5] if len(fields) > 5 else '*'
        for m in cve.get('cpe_matches', []):
            if not m['vulnerable'] or not m['criteria'].startswith(prefix):
                continue
            if m['has_range']:
                return True
            if m['criteria'].split(':')[5] == version:
                return True
        return False
    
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
        
        # Affected-product criteria, used to drop unbounded "all versions" matches
        cpe_matches = [
            {'criteria': m.get('criteria', ''),
             'vulnerable': m.get('vulnerable', False),
             'has_range': any(k.startswith('version') for k in m)}
            for config in cve.get('configurations', [])
            for node in config.get('nodes', [])
            for m in node.get('cpeMatch', [])
        ]
        
        return {
            'cve_id': cve_id,
            'description': description,
            'cvss_v3': cvss_v3,
            'cvss_v2': cvss_v2,
            'severity': severity,
            'published': published,
            'cwes': cwes,
            'references': references,
            'cpe_matches': cpe_matches
        }
    
    @staticmethod
    def get_severity_from_cvss(cvss_score: float) -> str:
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


# Global CVE lookup instance
cve_lookup = CVELookup()
