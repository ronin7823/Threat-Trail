# ThreatTrail 🔍

**Automated Incident Timeline Reconstructor for Security Operations**

ThreatTrail is an open-source DFIR (Digital Forensics and Incident Response) tool that automatically parses, correlates, and visualizes security events from multiple log sources to help incident responders quickly understand attack timelines and identify Indicators of Compromise (IOCs).

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## 🎯 Features

- **Multi-Source Log Parsing**: Supports Windows EVTX, Syslog, Apache/Nginx logs, and generic text logs
- **Intelligent Event Correlation**: Automatically identifies attack patterns:
  - Brute force attacks
  - Privilege escalation
  - Lateral movement
  - Suspicious process execution
  - Data exfiltration
- **Interactive Timeline Visualization**: Beautiful HTML timeline with threat scoring
- **IOC Extraction**: Automatically extracts IPs, domains, hashes, CVEs, and more
- **Incident Reports**: Generates comprehensive markdown reports with recommendations
- **Fast & Lightweight**: No heavy dependencies like ELK or Splunk required

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/ThreatTrail.git
cd ThreatTrail

# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Generate Sample Logs (for testing)

```bash
python generate_sample_logs.py
```

### Run Analysis

```bash
# Basic analysis
python threattrail.py -i sample_logs/ -o output/

# Full analysis with correlation, IOC extraction, and report
python threattrail.py -i sample_logs/ -o output/ --correlate --extract-iocs --report

# Analyze specific log type
python threattrail.py -i /var/log/auth.log -t syslog -o output/ --correlate
```

## 📊 Usage Examples

### Analyze Windows Event Logs
```bash
python threattrail.py -i Security.evtx -o investigation/ --correlate --report
```

### Analyze Web Server Logs
```bash
python threattrail.py -i /var/log/apache2/access.log -t apache -o web_analysis/
```

### Analyze Entire Log Directory
```bash
python threattrail.py -i /var/log/ -o full_analysis/ --correlate --extract-iocs --report
```

### Filter by Time Range
```bash
python threattrail.py -i logs/ -o output/ --start-time "2025-01-01 00:00:00" --end-time "2025-01-02 00:00:00"
```

## 📁 Project Structure

```
ThreatTrail/
├── threattrail.py              # Main entry point
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── generate_sample_logs.py    # Sample log generator
├── src/
│   ├── parsers/
│   │   └── log_parser.py      # Log parsing engine
│   ├── correlator/
│   │   └── event_correlator.py # Event correlation logic
│   ├── visualizer/
│   │   └── timeline_generator.py # Timeline visualization
│   └── utils/
│       ├── ioc_extractor.py   # IOC extraction
│       └── report_generator.py # Report generation
├── sample_logs/               # Sample log files (generated)
├── output/                    # Analysis output
└── tests/                     # Unit tests
```

## 🔧 Command-Line Options

```
usage: threattrail.py [-h] -i INPUT [-o OUTPUT] [-t {evtx,syslog,apache,auto}]
                      [--correlate] [--extract-iocs] [--report]
                      [--start-time START_TIME] [--end-time END_TIME] [-v]

ThreatTrail - Automated Incident Timeline Reconstructor

optional arguments:
  -h, --help            show this help message and exit
  -i INPUT, --input INPUT
                        Input log file or directory
  -o OUTPUT, --output OUTPUT
                        Output directory (default: output/)
  -t {evtx,syslog,apache,auto}, --type {evtx,syslog,apache,auto}
                        Log type (default: auto-detect)
  --correlate           Enable event correlation
  --extract-iocs        Extract Indicators of Compromise
  --report              Generate incident report
  --start-time START_TIME
                        Filter events after this time (YYYY-MM-DD HH:MM:SS)
  --end-time END_TIME   Filter events before this time (YYYY-MM-DD HH:MM:SS)
  -v, --verbose         Verbose output
```

## 📈 Output Files

ThreatTrail generates the following outputs:

- **timeline.html**: Interactive timeline visualization with threat scoring
- **incident_report.md**: Comprehensive incident analysis report
- **iocs.json**: Extracted Indicators of Compromise (if --extract-iocs used)

## 🎓 Use Cases

- **Incident Response**: Quickly reconstruct attack timelines during active incidents
- **Threat Hunting**: Identify suspicious patterns in historical logs
- **Security Audits**: Analyze log data for compliance and security posture
- **Training & Education**: Learn incident response techniques with realistic scenarios
- **CTF Competitions**: Analyze forensic log files in capture-the-flag events

## 🔒 Supported Log Formats

| Log Type | Format | Auto-Detection |
|----------|--------|----------------|
| Windows Event Logs | `.evtx` | ✅ |
| Linux Syslog | Standard syslog format | ✅ |
| Apache/Nginx | Combined log format | ✅ |
| Generic Logs | Text with timestamps | ✅ |

## 🛠️ Development

### Adding Custom Correlation Rules

Edit `src/correlator/event_correlator.py` and add your rule:

```python
def _detect_custom_attack(self, events: List[Dict[str, Any]]):
    """Detect custom attack pattern"""
    for event in events:
        # Your detection logic here
        if suspicious_condition:
            event['threat_score'] += 50
            event['threat_indicators'].append('Custom Attack')
```

### Running Tests

```bash
python -m pytest tests/
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📝 TODO / Roadmap

- [ ] Add SIGMA rule support
- [ ] Integrate with VirusTotal/AbuseIPDB APIs
- [ ] MITRE ATT&CK framework mapping
- [ ] Machine learning-based anomaly detection
- [ ] Docker containerization
- [ ] Real-time log monitoring mode
- [ ] Support for more log formats (Firewall, IDS/IPS)
- [ ] Export to STIX/TAXII formats

## 🙏 Acknowledgments

- Inspired by real-world incident response challenges
- Built for the security community
- Special thanks to open-source log analysis tools

## 📧 Contact

- **Author**: Nithin Soundararajan
- **GitHub**: [@ronin7823](https://github.com/ronin7823)
- **LinkedIn**: [Your Profile](https://linkedin.com/in/nithin-soundararajan)

---

⭐ If you find ThreatTrail useful, please consider giving it a star on GitHub!

**#DFIR #IncidentResponse #SecurityTools #ThreatHunting #OpenSource**
