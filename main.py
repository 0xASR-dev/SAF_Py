#!/usr/bin/env python3
"""
SAF-Py: Security Automation Framework
======================================

Command-line interface for security scanning, log analysis,
network monitoring, and report generation.

Usage:
    python main.py scan --target <ip/hostname> [--ports <range>]
    python main.py analyze-logs --path <log_file>
    python main.py network-check
    python main.py full-scan --target <ip/hostname>
    python main.py report --output <path>
"""

import argparse
import sys
import json
from pathlib import Path
from datetime import datetime

from saf_py import get_logger, Settings
from saf_py.modules.scanner import PortScanner, VulnerabilityMapper
from saf_py.modules.log_analyzer import LogParser, ThreatDetector
from saf_py.modules.network_monitor import TrafficAnalyzer
from saf_py.modules.ml_engine import AnomalyDetector
from saf_py.modules.scanner.enrichment import enrich_open_ports
from saf_py.modules.alerting import AlertManager
from saf_py.modules.reporting import ReportGenerator


# Initialize logger
logger = get_logger('saf_py.cli')


def print_banner():
    """Print SAF-Py banner."""
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║   ███████╗ █████╗ ███████╗   ██████╗ ██╗   ██╗           ║
    ║   ██╔════╝██╔══██╗██╔════╝   ██╔══██╗╚██╗ ██╔╝           ║
    ║   ███████╗███████║█████╗ ███╗██████╔╝ ╚████╔╝            ║
    ║   ╚════██║██╔══██║██╔══╝ ╚══╝██╔═══╝   ╚██╔╝             ║
    ║   ███████║██║  ██║██║        ██║        ██║              ║
    ║   ╚══════╝╚═╝  ╚═╝╚═╝        ╚═╝        ╚═╝              ║
    ║                                                           ║
    ║   Security Automation Framework using Python              ║
    ║   Version 1.0.0                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def cmd_scan(args):
    """Execute port scan command."""
    logger.info(f"Starting port scan on {args.target}")
    
    # Initialize modules
    scanner = PortScanner()
    vuln_mapper = VulnerabilityMapper()
    alert_manager = AlertManager()
    
    # Run port scan
    scan_results = scanner.run(
        target=args.target,
        ports=args.ports,
        timeout=args.timeout
    )
    
    if 'error' in scan_results:
        logger.error(f"Scan failed: {scan_results['error']}")
        return 1
    
    # Print scan results
    print(f"\n{'='*60}")
    print(f"Scan Results for: {args.target}")
    print(f"{'='*60}")
    print(f"Ports Scanned: {scan_results['ports_scanned']}")
    print(f"Open Ports: {len(scan_results['open_ports'])}")
    print()
    
    if scan_results['open_ports']:
        print("Open Ports:")
        print("-" * 50)
        for port_info in scan_results['open_ports']:
            print(f"  Port {port_info['port']:5d} - {port_info['service']:<15} [{port_info['state']}]")
            if port_info.get('banner'):
                print(f"          Banner: {port_info['banner'][:60]}")
    else:
        print("No open ports found.")
    
    # Map vulnerabilities
    vuln_results = vuln_mapper.run(scan_results)
    
    if vuln_results['total_vulnerabilities'] > 0:
        print(f"\n{'='*60}")
        print("Vulnerability Assessment")
        print(f"{'='*60}")
        print(f"Risk Score: {vuln_results['risk_score']:.1f}/10 ({vuln_results['risk_level']})")
        print(f"Total Vulnerabilities: {vuln_results['total_vulnerabilities']}")
        print()
        
        for vuln in vuln_results['vulnerabilities']:
            severity_color = {
                'CRITICAL': '\033[91m',
                'HIGH': '\033[91m',
                'MEDIUM': '\033[93m',
                'LOW': '\033[92m',
                'INFO': '\033[94m'
            }.get(vuln['severity'], '')
            reset = '\033[0m'
            
            print(f"  [{severity_color}{vuln['severity']}{reset}] {vuln['title']}")
            
            # Create alert for high/critical
            if vuln['severity'] in ['HIGH', 'CRITICAL']:
                alert_manager.alert_from_finding(vuln, source='vulnerability_scanner')
    
    # Version detection, NVD CVE lookup and TLS checks
    enriched = []
    if args.enrich:
        enriched = enrich_open_ports(args.target, scan_results['open_ports'])
        print(f"\n{'='*60}")
        print("Version, CVE and TLS checks")
        print(f"{'='*60}")
        if not enriched:
            print("  No product versions identified on open ports.")
        for finding in enriched:
            print(f"  [{finding['severity']}] {finding['title']}")
            if finding['severity'] in ['HIGH', 'CRITICAL']:
                alert_manager.alert_from_finding(finding, source='vulnerability_scanner')
    
    # Generate report if requested
    if args.report:
        all_findings = (scan_results.get('results', []) + vuln_results.get('vulnerabilities', [])
                        + enriched)
        report_gen = ReportGenerator()
        report_result = report_gen.run(
            findings=all_findings,
            output_path=args.report,
            title="Port Scan Report",
            target=args.target
        )
        print(f"\nReport generated: {report_result['generated_files']}")
    
    return 0


def cmd_analyze_logs(args):
    """Execute log analysis command."""
    logger.info(f"Analyzing logs: {args.path}")
    
    # Initialize modules
    parser = LogParser()
    detector = ThreatDetector()
    alert_manager = AlertManager()
    
    # Parse logs
    parse_results = parser.run(
        log_path=args.path,
        log_format=args.format
    )
    
    if 'error' in parse_results:
        logger.error(f"Parse failed: {parse_results['error']}")
        return 1
    
    print(f"\n{'='*60}")
    print(f"Log Analysis Results")
    print(f"{'='*60}")
    print(f"File: {parse_results['file']}")
    print(f"Format: {parse_results['format']}")
    print(f"Total Entries: {parse_results['total_entries']}")
    
    # Detect threats
    threat_results = detector.run(parse_results)
    
    print(f"\nThreats Detected: {threat_results['total_threats']}")
    
    if threat_results['severity_counts']:
        print("\nSeverity Distribution:")
        for sev, count in threat_results['severity_counts'].items():
            print(f"  {sev}: {count}")
    
    if threat_results['findings']:
        print(f"\n{'='*60}")
        print("Threat Findings")
        print(f"{'='*60}")
        
        for finding in threat_results['findings'][:20]:  # Limit output
            print(f"\n[{finding['severity']}] {finding['title']}")
            print(f"  {finding['description']}")
            if finding.get('evidence'):
                evidence = finding['evidence'][:100] + '...' if len(finding.get('evidence', '')) > 100 else finding.get('evidence', '')
                print(f"  Evidence: {evidence}")
            
            # Create alerts
            if finding['severity'] in ['HIGH', 'CRITICAL']:
                alert_manager.alert_from_finding(finding, source='log_analyzer')
    
    # ML Analysis if requested
    if args.ml:
        print(f"\n{'='*60}")
        print("ML Anomaly Detection")
        print(f"{'='*60}")
        
        ml_detector = AnomalyDetector()
        ml_results = ml_detector.run(parse_results.get('dataframe'))
        
        print(f"Anomalies Detected: {ml_results['total_anomalies']}")
        print(f"Anomaly Rate: {ml_results['anomaly_rate']*100:.2f}%")
    
    # Generate report if requested
    if args.report:
        report_gen = ReportGenerator()
        report_result = report_gen.run(
            findings=threat_results['findings'],
            output_path=args.report,
            title="Log Analysis Report",
            target=args.path
        )
        print(f"\nReport generated: {report_result['generated_files']}")
    
    return 0


def cmd_network_check(args):
    """Execute network check command."""
    logger.info("Running network security check")
    
    analyzer = TrafficAnalyzer()
    alert_manager = AlertManager()
    
    results = analyzer.run(analyze_connections=True)
    
    print(f"\n{'='*60}")
    print("Network Security Check")
    print(f"{'='*60}")
    print(f"Findings: {results['total_findings']}")
    
    if results['findings']:
        for finding in results['findings']:
            print(f"\n[{finding['severity']}] {finding['title']}")
            print(f"  {finding['description']}")
            
            if finding['severity'] in ['HIGH', 'CRITICAL']:
                alert_manager.alert_from_finding(finding, source='network_monitor')
    else:
        print("\nNo suspicious network activity detected.")
    
    return 0


def cmd_full_scan(args):
    """Execute comprehensive security scan."""
    logger.info(f"Starting full security scan on {args.target}")
    
    print_banner()
    
    all_findings = []
    alert_manager = AlertManager()
    
    # Port Scanning
    print(f"\n{'='*60}")
    print("Phase 1: Port Scanning")
    print(f"{'='*60}")
    
    scanner = PortScanner()
    scan_results = scanner.run(target=args.target, ports=args.ports)
    
    if 'error' not in scan_results:
        print(f"Open ports found: {len(scan_results['open_ports'])}")
        
        # Vulnerability mapping
        vuln_mapper = VulnerabilityMapper()
        vuln_results = vuln_mapper.run(scan_results)
        all_findings.extend(vuln_results.get('vulnerabilities', []))
        
        print(f"Vulnerabilities identified: {vuln_results['total_vulnerabilities']}")
        print(f"Risk Score: {vuln_results['risk_score']:.1f}/10")
    
    # Network Analysis
    print(f"\n{'='*60}")
    print("Phase 2: Network Analysis")
    print(f"{'='*60}")
    
    network_analyzer = TrafficAnalyzer()
    network_results = network_analyzer.run()
    all_findings.extend(network_results.get('findings', []))
    
    print(f"Network issues found: {network_results['total_findings']}")
    
    # Log Analysis (if log path provided)
    if args.logs:
        print(f"\n{'='*60}")
        print("Phase 3: Log Analysis")
        print(f"{'='*60}")
        
        parser = LogParser()
        detector = ThreatDetector()
        
        parse_results = parser.run(args.logs)
        if 'error' not in parse_results:
            threat_results = detector.run(parse_results)
            all_findings.extend(threat_results.get('findings', []))
            print(f"Log entries analyzed: {parse_results['total_entries']}")
            print(f"Threats detected: {threat_results['total_threats']}")
    
    # Summary
    print(f"\n{'='*60}")
    print("SCAN SUMMARY")
    print(f"{'='*60}")
    print(f"Total Findings: {len(all_findings)}")
    
    severity_counts = {}
    for f in all_findings:
        sev = f.get('severity', 'INFO')
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    print("\nBy Severity:")
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        count = severity_counts.get(sev, 0)
        if count > 0:
            print(f"  {sev}: {count}")
    
    # Generate alerts for critical/high findings
    for finding in all_findings:
        if finding.get('severity') in ['HIGH', 'CRITICAL']:
            alert_manager.alert_from_finding(finding, source='full_scan')
    
    # Generate report
    output_path = args.output or f"data/reports/full_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    report_gen = ReportGenerator()
    report_result = report_gen.run(
        findings=all_findings,
        output_path=output_path,
        title="Full Security Assessment",
        target=args.target
    )
    
    print(f"\nReport generated:")
    for path in report_result['generated_files']:
        print(f"  - {path}")
    
    return 0


def cmd_demo(args):
    """Run demo with sample data."""
    print_banner()
    print("\n🔧 Running SAF-Py Demo...\n")
    
    # Demo port scan on localhost
    print("1. Port Scan Demo (localhost)")
    print("-" * 40)
    scanner = PortScanner()
    scan_results = scanner.quick_scan('127.0.0.1')
    print(f"   Open ports found: {len(scan_results.get('open_ports', []))}")
    
    # Demo log analysis with sample data
    sample_log = Path(__file__).parent / 'data' / 'sample_logs' / 'auth.log'
    if sample_log.exists():
        print("\n2. Log Analysis Demo")
        print("-" * 40)
        parser = LogParser()
        detector = ThreatDetector()
        parse_results = parser.run(str(sample_log))
        threat_results = detector.run(parse_results)
        print(f"   Log entries parsed: {parse_results['total_entries']}")
        print(f"   Threats detected: {threat_results['total_threats']}")
    
    # Demo network check
    print("\n3. Network Check Demo")
    print("-" * 40)
    analyzer = TrafficAnalyzer()
    results = analyzer.run()
    print(f"   Suspicious findings: {results['total_findings']}")
    
    print("\n✅ Demo complete! Check the generated reports in data/reports/")
    return 0


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='SAF-Py: Security Automation Framework',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python main.py scan --target 192.168.1.1 --ports 1-1000
  python main.py analyze-logs --path /var/log/auth.log
  python main.py full-scan --target 192.168.1.1 --output report
  python main.py demo
        '''
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Perform port scan')
    scan_parser.add_argument('--target', '-t', required=True, help='Target IP or hostname')
    scan_parser.add_argument('--ports', '-p', default='1-1000', help='Port range (e.g., 1-1000, 80,443)')
    scan_parser.add_argument('--timeout', type=float, default=2, help='Connection timeout')
    scan_parser.add_argument('--report', '-r', help='Generate report to path')
    scan_parser.add_argument('--enrich', action='store_true',
                             help='Detect versions, look up CVEs in the NVD (internet) and check TLS')
    
    # Log analysis command
    log_parser = subparsers.add_parser('analyze-logs', help='Analyze log files')
    log_parser.add_argument('--path', '-p', required=True, help='Path to log file')
    log_parser.add_argument('--format', '-f', help='Log format (auto-detected if not specified)')
    log_parser.add_argument('--ml', action='store_true', help='Enable ML anomaly detection')
    log_parser.add_argument('--report', '-r', help='Generate report to path')
    
    # Network check command
    net_parser = subparsers.add_parser('network-check', help='Check network security')
    
    # Full scan command
    full_parser = subparsers.add_parser('full-scan', help='Comprehensive security scan')
    full_parser.add_argument('--target', '-t', required=True, help='Target IP or hostname')
    full_parser.add_argument('--ports', '-p', default='1-1000', help='Port range')
    full_parser.add_argument('--logs', '-l', help='Log file to analyze')
    full_parser.add_argument('--output', '-o', help='Report output path')
    
    # Demo command
    demo_parser = subparsers.add_parser('demo', help='Run demo with sample data')
    
    args = parser.parse_args()
    
    if not args.command:
        print_banner()
        parser.print_help()
        return 0
    
    # Route to appropriate command
    commands = {
        'scan': cmd_scan,
        'analyze-logs': cmd_analyze_logs,
        'network-check': cmd_network_check,
        'full-scan': cmd_full_scan,
        'demo': cmd_demo,
    }
    
    return commands[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
