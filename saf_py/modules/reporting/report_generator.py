"""
Report Generator Module for SAF-Py
==================================

Generates comprehensive security assessment reports in multiple formats.
"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from pathlib import Path

from saf_py.core.base_module import BaseModule
from saf_py.config.settings import Settings
from saf_py.utils.helpers import ensure_directory, sanitize_filename

try:
    from jinja2 import Environment, FileSystemLoader, BaseLoader
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False


# Default HTML template
DEFAULT_HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} - Security Assessment Report</title>
    <style>
        :root {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #334155;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --accent: #3b82f6;
            --success: #22c55e;
            --warning: #eab308;
            --danger: #ef4444;
            --critical: #dc2626;
        }
        
        * { box-sizing: border-box; margin: 0; padding: 0; }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }
        
        .container { max-width: 1200px; margin: 0 auto; }
        
        header {
            background: linear-gradient(135deg, var(--bg-secondary), var(--bg-card));
            padding: 2rem;
            border-radius: 1rem;
            margin-bottom: 2rem;
            border: 1px solid rgba(255,255,255,0.1);
        }
        
        h1 {
            font-size: 2rem;
            margin-bottom: 0.5rem;
            background: linear-gradient(90deg, var(--accent), #8b5cf6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .meta { color: var(--text-secondary); font-size: 0.9rem; }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        
        .summary-card {
            background: var(--bg-secondary);
            padding: 1.5rem;
            border-radius: 0.75rem;
            border: 1px solid rgba(255,255,255,0.05);
        }
        
        .summary-card h3 { color: var(--text-secondary); font-size: 0.85rem; margin-bottom: 0.5rem; }
        .summary-card .value { font-size: 2rem; font-weight: bold; }
        
        .critical { color: var(--critical); }
        .high { color: var(--danger); }
        .medium { color: var(--warning); }
        .low { color: var(--success); }
        .info { color: var(--accent); }
        
        section {
            background: var(--bg-secondary);
            padding: 1.5rem;
            border-radius: 0.75rem;
            margin-bottom: 1.5rem;
            border: 1px solid rgba(255,255,255,0.05);
        }
        
        section h2 {
            font-size: 1.25rem;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        .finding {
            background: var(--bg-card);
            padding: 1rem;
            border-radius: 0.5rem;
            margin-bottom: 1rem;
            border-left: 4px solid var(--accent);
        }
        
        .finding.severity-critical { border-left-color: var(--critical); }
        .finding.severity-high { border-left-color: var(--danger); }
        .finding.severity-medium { border-left-color: var(--warning); }
        .finding.severity-low { border-left-color: var(--success); }
        
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 0.5rem;
        }
        
        .finding-title { font-weight: 600; }
        
        .severity-badge {
            padding: 0.25rem 0.75rem;
            border-radius: 1rem;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }
        
        .severity-badge.critical { background: var(--critical); }
        .severity-badge.high { background: var(--danger); }
        .severity-badge.medium { background: var(--warning); color: #000; }
        .severity-badge.low { background: var(--success); }
        .severity-badge.info { background: var(--accent); }
        
        .finding-content { color: var(--text-secondary); font-size: 0.9rem; }
        .finding-evidence { 
            background: var(--bg-primary); 
            padding: 0.75rem; 
            border-radius: 0.25rem; 
            margin-top: 0.5rem;
            font-family: monospace;
            font-size: 0.8rem;
            overflow-x: auto;
        }
        
        .recommendation {
            margin-top: 0.5rem;
            padding: 0.5rem;
            background: rgba(34, 197, 94, 0.1);
            border-radius: 0.25rem;
            font-size: 0.85rem;
        }
        
        .recommendation::before { content: "💡 "; }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
        }
        
        th, td {
            padding: 0.75rem;
            text-align: left;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        th { color: var(--text-secondary); font-weight: 600; }
        
        footer {
            text-align: center;
            padding: 2rem;
            color: var(--text-secondary);
            font-size: 0.85rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ {{ title }}</h1>
            <p class="meta">
                Generated: {{ generated_at }}<br>
                Target: {{ target | default('N/A') }}<br>
                Framework: SAF-Py Security Automation Framework
            </p>
        </header>
        
        {% if executive_summary %}
        <section>
            <h2>📋 Executive Summary</h2>
            <p>{{ executive_summary }}</p>
        </section>
        {% endif %}
        
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Total Findings</h3>
                <div class="value">{{ total_findings }}</div>
            </div>
            <div class="summary-card">
                <h3>Critical</h3>
                <div class="value critical">{{ severity_counts.CRITICAL | default(0) }}</div>
            </div>
            <div class="summary-card">
                <h3>High</h3>
                <div class="value high">{{ severity_counts.HIGH | default(0) }}</div>
            </div>
            <div class="summary-card">
                <h3>Medium</h3>
                <div class="value medium">{{ severity_counts.MEDIUM | default(0) }}</div>
            </div>
            <div class="summary-card">
                <h3>Risk Score</h3>
                <div class="value {% if risk_score >= 8 %}critical{% elif risk_score >= 6 %}high{% elif risk_score >= 4 %}medium{% else %}low{% endif %}">
                    {{ "%.1f"|format(risk_score) }}/10
                </div>
            </div>
        </div>
        
        {% if findings %}
        <section>
            <h2>🔍 Detailed Findings</h2>
            {% for finding in findings %}
            <div class="finding severity-{{ finding.severity | lower }}">
                <div class="finding-header">
                    <span class="finding-title">{{ finding.title }}</span>
                    <span class="severity-badge {{ finding.severity | lower }}">{{ finding.severity }}</span>
                </div>
                <div class="finding-content">
                    <p>{{ finding.description }}</p>
                    {% if finding.evidence %}
                    <div class="finding-evidence">{{ finding.evidence }}</div>
                    {% endif %}
                    {% if finding.recommendation %}
                    <div class="recommendation">{{ finding.recommendation }}</div>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
        </section>
        {% endif %}
        
        {% if recommendations %}
        <section>
            <h2>✅ Recommendations</h2>
            <ul>
            {% for rec in recommendations %}
                <li>{{ rec }}</li>
            {% endfor %}
            </ul>
        </section>
        {% endif %}
        
        <footer>
            <p>Generated by SAF-Py Security Automation Framework</p>
            <p>Report ID: {{ report_id }}</p>
        </footer>
    </div>
</body>
</html>
'''


class ReportGenerator(BaseModule):
    """
    Security report generator.
    
    Creates comprehensive security assessment reports in JSON and HTML formats
    with executive summaries, findings, and recommendations.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the report generator.
        
        Args:
            config: Optional configuration override
        """
        super().__init__('report_generator', config)
        settings = Settings()
        
        self.output_formats = self.config.get(
            'formats',
            settings.get('reporting.formats', ['json', 'html'])
        )
        self.include_executive_summary = self.config.get(
            'include_executive_summary',
            settings.get('reporting.include_executive_summary', True)
        )
        self.include_recommendations = self.config.get(
            'include_recommendations',
            settings.get('reporting.include_recommendations', True)
        )
        
        # Setup Jinja2 if available
        if JINJA2_AVAILABLE:
            # Findings carry attacker-controlled text (log lines, banners): always escape
            self.jinja_env = Environment(loader=BaseLoader(), autoescape=True)
            self.html_template = self.jinja_env.from_string(DEFAULT_HTML_TEMPLATE)
    
    def run(
        self,
        findings: List[Dict[str, Any]],
        output_path: str,
        title: str = "Security Assessment Report",
        target: Optional[str] = None,
        additional_data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Generate security report.
        
        Args:
            findings: List of finding dictionaries
            output_path: Base output path (without extension)
            title: Report title
            target: Target system/host
            additional_data: Additional data to include
            
        Returns:
            Dictionary with report metadata and paths
        """
        self.start()
        
        # Prepare report data
        report_data = self._prepare_report_data(
            findings=findings,
            title=title,
            target=target,
            additional_data=additional_data
        )
        
        # Ensure output directory exists
        output_base = Path(output_path)
        ensure_directory(str(output_base.parent))
        
        generated_files = []
        
        # Generate JSON report
        if 'json' in self.output_formats:
            json_path = self._generate_json(report_data, output_base)
            generated_files.append(json_path)
        
        # Generate HTML report
        if 'html' in self.output_formats:
            html_path = self._generate_html(report_data, output_base)
            if html_path:
                generated_files.append(html_path)
        
        self.stop()
        
        return {
            'report_id': report_data['report_id'],
            'title': title,
            'generated_files': generated_files,
            'total_findings': len(findings),
            'summary': self.get_summary()
        }
    
    def _prepare_report_data(
        self,
        findings: List[Dict[str, Any]],
        title: str,
        target: Optional[str],
        additional_data: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Prepare comprehensive report data."""
        
        # Calculate severity counts
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for finding in findings:
            sev = finding.get('severity', 'INFO').upper()
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(severity_counts)
        
        # Generate executive summary
        executive_summary = None
        if self.include_executive_summary:
            executive_summary = self._generate_executive_summary(
                findings, severity_counts, risk_score, target
            )
        
        # Generate recommendations
        recommendations = None
        if self.include_recommendations:
            recommendations = self._generate_recommendations(findings, severity_counts)
        
        return {
            'report_id': f"SAF-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            'title': title,
            'target': target,
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'total_findings': len(findings),
            'severity_counts': severity_counts,
            'risk_score': risk_score,
            'risk_level': self._get_risk_level(risk_score),
            'executive_summary': executive_summary,
            'findings': findings,
            'recommendations': recommendations,
            'additional_data': additional_data or {},
            'framework': {
                'name': 'SAF-Py',
                'version': '1.0.0'
            }
        }
    
    def _calculate_risk_score(self, severity_counts: Dict[str, int]) -> float:
        """Calculate risk score based on findings."""
        weights = {'CRITICAL': 10, 'HIGH': 7, 'MEDIUM': 4, 'LOW': 2, 'INFO': 0.5}
        total = sum(severity_counts.get(s, 0) * w for s, w in weights.items())
        return min(10.0, total)
    
    def _get_risk_level(self, score: float) -> str:
        """Get risk level string from score."""
        if score >= 8: return 'CRITICAL'
        if score >= 6: return 'HIGH'
        if score >= 4: return 'MEDIUM'
        if score >= 2: return 'LOW'
        return 'MINIMAL'
    
    def _generate_executive_summary(
        self,
        findings: List[Dict[str, Any]],
        severity_counts: Dict[str, int],
        risk_score: float,
        target: Optional[str]
    ) -> str:
        """Generate executive summary paragraph."""
        target_text = f" on {target}" if target else ""
        
        critical_high = severity_counts.get('CRITICAL', 0) + severity_counts.get('HIGH', 0)
        
        summary = f"A security assessment was conducted{target_text}, identifying {len(findings)} potential security issues. "
        
        if critical_high > 0:
            summary += f"Of these, {critical_high} are classified as Critical or High severity and require immediate attention. "
        
        risk_level = self._get_risk_level(risk_score)
        summary += f"The overall risk level is assessed as {risk_level} with a risk score of {risk_score:.1f}/10. "
        
        if severity_counts.get('CRITICAL', 0) > 0:
            summary += "Critical vulnerabilities were identified that could lead to system compromise. Immediate remediation is strongly recommended."
        elif severity_counts.get('HIGH', 0) > 0:
            summary += "High severity issues should be addressed as soon as possible to reduce attack surface."
        else:
            summary += "No critical issues were identified, but recommended improvements should be implemented to maintain security posture."
        
        return summary
    
    def _generate_recommendations(
        self,
        findings: List[Dict[str, Any]],
        severity_counts: Dict[str, int]
    ) -> List[str]:
        """Generate recommendations based on findings."""
        recommendations = []
        
        # Priority-based recommendations
        if severity_counts.get('CRITICAL', 0) > 0:
            recommendations.append("🔴 Address all CRITICAL severity findings immediately - these represent active or imminent threats.")
        
        if severity_counts.get('HIGH', 0) > 0:
            recommendations.append("🟠 Remediate HIGH severity issues within 48-72 hours to reduce significant risk exposure.")
        
        # Gather unique recommendations from findings
        seen_recs = set()
        for finding in findings:
            rec = finding.get('recommendation')
            if rec and rec not in seen_recs:
                seen_recs.add(rec)
                recommendations.append(rec)
        
        # General recommendations
        recommendations.extend([
            "Implement regular security assessments to maintain awareness of vulnerabilities.",
            "Enable comprehensive logging and monitoring for security-relevant events.",
            "Keep all systems and software updated with latest security patches.",
            "Follow the principle of least privilege for all access controls."
        ])
        
        return recommendations[:15]  # Limit to top 15
    
    def _generate_json(self, report_data: Dict[str, Any], output_base: Path) -> str:
        """Generate JSON report file."""
        json_path = str(output_base) + '.json'
        
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        self.logger.info(f"Generated JSON report: {json_path}")
        return json_path
    
    def _generate_html(self, report_data: Dict[str, Any], output_base: Path) -> Optional[str]:
        """Generate HTML report file."""
        if not JINJA2_AVAILABLE:
            self.logger.warning("Jinja2 not available, skipping HTML report")
            return None
        
        html_path = str(output_base) + '.html'
        
        try:
            html_content = self.html_template.render(**report_data)
            
            with open(html_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            self.logger.info(f"Generated HTML report: {html_path}")
            return html_path
            
        except Exception as e:
            self.logger.error(f"HTML generation failed: {e}")
            return None
