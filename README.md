# SAF-Py: Security Automation Framework

<div align="center">

![SAF-Py](https://img.shields.io/badge/SAF--Py-Security%20Framework-blue?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.8+-green?style=for-the-badge&logo=python)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

**A Python-based security automation framework for vulnerability scanning, log analysis, network monitoring, and ML-driven anomaly detection.**

</div>

---

## 🚀 Features

- **🔍 Vulnerability Scanner** - Port scanning, service detection, and vulnerability mapping
- **📊 Log Analyzer** - Multi-format log parsing with threat detection rules
- **🌐 Network Monitor** - Traffic analysis and suspicious connection detection
- **🤖 ML Anomaly Detection** - Isolation Forest and statistical anomaly detection
- **🚨 Alert System** - Multi-level severity alerts with console and file output
- **📋 Report Generator** - Professional HTML and JSON security reports

---

## 📦 Installation

```bash
# Clone the repository
cd SAF_Py

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
.\venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

### Optional: Install Nmap (for enhanced port scanning)
- **Windows**: Download from [nmap.org](https://nmap.org/download.html)
- **Linux**: `sudo apt install nmap`
- **Mac**: `brew install nmap`

---

## 🎯 Quick Start

### Run Demo
```bash
python main.py demo
```

### Port Scan
```bash
# Scan a target
python main.py scan --target 192.168.1.1 --ports 1-1000

# Quick scan with report
python main.py scan --target 192.168.1.1 --report data/reports/scan_report
```

### Log Analysis
```bash
# Analyze log file
python main.py analyze-logs --path /var/log/auth.log

# With ML anomaly detection
python main.py analyze-logs --path logs/access.log --ml --report data/reports/log_report
```

### Network Check
```bash
python main.py network-check
```

### Full Security Scan
```bash
python main.py full-scan --target 192.168.1.1 --logs /var/log/auth.log --output myreport
```

---

## 📁 Project Structure

```
SAF_Py/
├── saf_py/
│   ├── config/          # Configuration management
│   ├── core/            # Base classes and logging
│   ├── modules/
│   │   ├── scanner/     # Port scanning & vulnerability mapping
│   │   ├── log_analyzer/# Log parsing & threat detection
│   │   ├── network_monitor/  # Network traffic analysis
│   │   ├── ml_engine/   # ML anomaly detection
│   │   ├── alerting/    # Alert management
│   │   └── reporting/   # Report generation
│   └── utils/           # Helper utilities
├── data/
│   ├── sample_logs/     # Sample log files for testing
│   └── reports/         # Generated reports
├── tests/               # Unit tests
├── main.py              # CLI entry point
├── config.yaml          # Configuration file
└── requirements.txt     # Dependencies
```

---

## ⚙️ Configuration

Edit `config.yaml` to customize:

```yaml
scanner:
  default_ports: "1-1000"
  timeout: 30

log_analyzer:
  failed_login_threshold: 5
  time_window_minutes: 10

ml_engine:
  contamination: 0.1
  anomaly_threshold: 0.5

alerting:
  console_output: true
  log_to_file: true
```

---

## 🔧 Module Usage

### Port Scanner
```python
from saf_py.modules.scanner import PortScanner, VulnerabilityMapper

scanner = PortScanner()
results = scanner.run(target="192.168.1.1", ports="1-1000")

vuln_mapper = VulnerabilityMapper()
vulns = vuln_mapper.run(results)
```

### Log Analyzer
```python
from saf_py.modules.log_analyzer import LogParser, ThreatDetector

parser = LogParser()
logs = parser.run(log_path="/var/log/auth.log")

detector = ThreatDetector()
threats = detector.run(logs)
```

### ML Anomaly Detection
```python
from saf_py.modules.ml_engine import AnomalyDetector

detector = AnomalyDetector()
results = detector.run(data=dataframe)
```

### Report Generation
```python
from saf_py.modules.reporting import ReportGenerator

report_gen = ReportGenerator()
report = report_gen.run(
    findings=all_findings,
    output_path="data/reports/report",
    title="Security Assessment"
)
```

---

## ⚠️ Important Notes

- **Legal**: Only scan systems you own or have explicit permission to test
- **Privileges**: Some features require administrator/root access
- **Network**: Port scanning may trigger security alerts on monitored networks

---

## 📊 Sample Reports

Reports are generated in both **JSON** (machine-readable) and **HTML** (human-readable) formats:

- Executive summary with risk assessment
- Detailed findings with severity levels
- Actionable recommendations
- Professional dark-themed styling

---

## 🛠️ Development

### Run Tests
```bash
python -m pytest tests/ -v
```

### Add Custom Detection Rule
```python
detector = ThreatDetector()
detector.add_rule(
    rule_id="CUSTOM-001",
    name="Custom Detection",
    pattern=r"suspicious_pattern",
    severity="HIGH",
    category="custom",
    description="Custom detection rule"
)
```

---

## 📜 License

MIT License - See [LICENSE](LICENSE) for details.

---

## 👤 Author

SAF-Py Security Automation Framework

---

<div align="center">
<strong>🛡️ Stay Secure with SAF-Py</strong>
</div>
