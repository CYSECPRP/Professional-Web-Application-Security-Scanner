# 🔒 Web Application Security Scanner

Professional-grade web vulnerability assessment tool for automated security testing.

## 📋 Overview

The Web Application Security Scanner is a comprehensive tool designed to identify common web vulnerabilities following OWASP testing methodologies. It performs automated security assessments including XSS, SQL injection, directory traversal, and security header analysis.

## ✨ Features

### **Vulnerability Detection**
- ✅ **Cross-Site Scripting (XSS)** - 8 different payload types
- ✅ **SQL Injection** - 10 database error pattern detection
- ✅ **Directory Traversal** - 7 traversal techniques
- ✅ **Security Headers Analysis** - 7 critical security headers
- ✅ **SSL/TLS Security** - HTTPS implementation check
- ✅ **Information Disclosure** - robots.txt analysis

### **Professional Features**
- 🚀 **Multi-threaded scanning** for improved performance
- 📊 **Comprehensive reporting** (JSON/HTML formats)
- 🎯 **Severity classification** (Critical/High/Medium/Low)
- 📝 **Detailed vulnerability information** with remediation guidance
- 🔍 **Verbose logging** for debugging and analysis
- ⚙️ **Configurable scan options** for customized assessments

## 🚀 Quick Start

### **Basic Usage**
```bash
# Simple scan
python3 web_security_scanner.py http://target-website.com

# Verbose output with HTML report
python3 web_security_scanner.py -v --format html -o report.html https://example.com

# Scan without form testing
python3 web_security_scanner.py --no-forms http://example.com
```

### **Command Line Options**
```bash
Usage: web_security_scanner.py [OPTIONS] URL

Required:
  URL                     Target URL to scan (e.g., http://example.com)

Optional Arguments:
  -v, --verbose          Enable detailed logging output
  -f, --format FORMAT    Output format: json (default) or html
  -o, --output FILE      Custom output file path
  --no-forms            Skip form-based vulnerability testing
  --no-headers          Skip security headers analysis
  --no-robots           Skip robots.txt information disclosure check

Examples:
  python3 web_security_scanner.py http://testsite.com
  python3 web_security_scanner.py -v -f html -o scan_report.html https://example.com
  python3 web_security_scanner.py --no-forms --no-headers http://api.example.com
```

## 🛡️ Security Testing Capabilities

### **Cross-Site Scripting (XSS) Detection**
Tests for reflected XSS vulnerabilities using various payload techniques:
```javascript
// Payload examples tested:
<script>alert("XSS-Test")</script>
"><img src=x onerror=alert("XSS-Test")>
javascript:alert("XSS-Test")
<svg onload=alert("XSS-Test")>
```

**Detection Method:**
- Form parameter injection
- Response content analysis
- Context-aware severity classification
- Multiple encoding bypass attempts

SQL Injection Detection
Comprehensive SQL injection testing across multiple database types:
sql-- Test payloads include:
' OR '1'='1
' UNION SELECT database()--
admin'--
' AND (SELECT COUNT(*) FROM information_schema.tables)>0--
Database Support:

MySQL/MariaDB error detection
PostgreSQL vulnerability identification
SQLite injection testing
Microsoft SQL Server error patterns
Oracle database error recognition

Detection Techniques:

Error-based SQL injection
Union-based injection testing
Boolean-based blind SQL injection indicators
Time-based detection (future enhancement)

Directory Traversal Testing
Tests for path traversal vulnerabilities using various encoding techniques:
bash# Payload examples:
../../../../etc/passwd
..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts
..%2f..%2f..%2f..%2fetc%2fpasswd
php://filter/read=convert.base64-encode/resource=index.php
Detection Indicators:

Unix system file access (root:x:0:0:)
Windows system file disclosure
PHP source code exposure
Configuration file access
Application source disclosure

Security Headers Analysis
Comprehensive security header assessment:
HeaderPurposeRisk LevelContent-Security-PolicyXSS protectionHIGHStrict-Transport-SecurityHTTPS enforcementMEDIUMX-Frame-OptionsClickjacking protectionMEDIUMX-Content-Type-OptionsMIME sniffing protectionLOWX-XSS-ProtectionLegacy XSS protectionLOWReferrer-PolicyReferrer information controlLOWPermissions-PolicyFeature policy controlLOW
📊 Report Generation
JSON Report Format
json{
  "target": "https://example.com",
  "scan_time": "2025-09-21T10:30:00",
  "vulnerabilities": [
    {
      "type": "Cross-Site Scripting (XSS)",
      "severity": "HIGH",
      "url": "https://example.com/search",
      "payload": "<script>alert('XSS-Test')</script>",
      "method": "GET",
      "parameters": ["q"],
      "form_action": "/search"
    }
  ],
  "summary": {
    "total_vulnerabilities": 3,
    "severity_breakdown": {
      "CRITICAL": 1,
      "HIGH": 1,
      "MEDIUM": 1,
      "LOW": 0
    },
    "risk_level": "CRITICAL"
  }
}
HTML Report Features

Professional styling with severity color coding
Executive summary with key metrics
Detailed vulnerability descriptions
Remediation recommendations
Responsive design for various devices

⚙️ Installation & Dependencies
Requirements
bash# Python 3.6+ required
pip3 install -r requirements.txt
Dependencies
txtrequests>=2.25.1
beautifulsoup4>=4.9.3
lxml>=4.6.3
urllib3>=1.26.5
Installation Steps
bash# Clone the repository
git clone https://github.com/your-username/cybersecurity-portfolio.git
cd cybersecurity-portfolio/tools/web-security

# Install dependencies
pip3 install requests beautifulsoup4 lxml

# Make executable (Linux/Mac)
chmod +x web_security_scanner.py

# Run test scan
python3 web_security_scanner.py http://testphp.vulnweb.com/
🎯 Usage Examples
Example 1: Basic Security Assessment
bashpython3 web_security_scanner.py https://demo.testfire.net/

# Output:
🔒 Web Application Security Scanner v1.0
==================================================
Target: https://demo.testfire.net/
Timestamp: 2025-09-21 10:30:00
==================================================

[10:30:15] 🔍 Starting comprehensive security scan of https://demo.testfire.net/
[10:30:16] 🔍 Analyzing security headers
[10:30:16] ❌ Content-Security-Policy: Missing
[10:30:16] ❌ X-Frame-Options: Missing
[10:30:17] 🔍 Found 3 forms on https://demo.testfire.net/
[10:30:18] ❌ XSS vulnerability found in form at https://demo.testfire.net/search

📊 SCAN RESULTS
============================================================
🎯 Target: https://demo.testfire.net/
⏰ Scan Time: 2025-09-21T10:30:00
🔍 Total Vulnerabilities: 5
⚠️  Risk Level: HIGH

📈 Severity Breakdown:
  🔴 Critical: 0
  🟠 High: 2
  🟡 Medium: 2
  🟢 Low: 1

💾 Detailed report saved to: security_scan_https___demo.testfire.net_20250921_103000.json
Example 2: Comprehensive Scan with HTML Report
bashpython3 web_security_scanner.py -v --format html -o security_assessment.html https://example.com

# Creates detailed HTML report with:
# - Executive summary
# - Vulnerability details
# - Remediation guidance
# - Technical appendix
Example 3: API Endpoint Testing
bash# Skip form testing for API endpoints
python3 web_security_scanner.py --no-forms https://api.example.com/v1

# Focus on headers and directory traversal
python3 web_security_scanner.py --no-forms -v https://api.example.com
🔬 Testing Methodology
OWASP Testing Guide Compliance
This tool follows OWASP Testing Guide v4.0 methodologies:

Information Gathering (OTG-INFO-001 to OTG-INFO-010)

robots.txt analysis
HTTP method testing
Security header enumeration


Input Validation Testing (OTG-INPVAL-001 to OTG-INPVAL-017)

Reflected XSS testing
SQL injection detection
Path traversal identification


Error Handling (OTG-ERR-001 to OTG-ERR-002)

Error message analysis
Stack trace detection



Scanning Process Flow
1. Target Validation
   ├── URL parsing and validation
   ├── SSL/TLS security check
   └── Initial connectivity test

2. Information Gathering
   ├── robots.txt analysis
   ├── Security headers enumeration
   └── Form discovery

3. Vulnerability Testing
   ├── XSS payload injection
   ├── SQL injection testing
   └── Directory traversal attempts

4. Report Generation
   ├── Severity classification
   ├── Risk assessment
   └── Output formatting
🛠️ Advanced Configuration
Custom Payload Integration
python# Extend payloads for specific testing scenarios
scanner = WebSecurityScanner()

# Add custom XSS payloads
custom_xss = ['<img src=x onerror=console.log("Custom-XSS")>']
scanner.xss_payloads.extend(custom_xss)

# Add custom SQL injection tests
custom_sqli = ["' OR SLEEP(5)--"]
scanner.sqli_payloads.extend(custom_sqli)
Threading Configuration
python# Adjust concurrent request settings
scanner.session.adapters['http://'].max_retries = 3
scanner.session.adapters['https://'].max_retries = 3
🚨 Legal and Ethical Considerations
⚠️ IMPORTANT: Authorized Testing Only
This tool is designed for authorized security testing only. Users must:

✅ Obtain explicit written permission before testing
✅ Test only systems you own or have authorization to test
✅ Follow responsible disclosure practices
✅ Comply with local and international laws
✅ Use findings to improve security, not exploit vulnerabilities

Recommended Testing Targets
Safe, legal targets for practice and learning:

DVWA (Damn Vulnerable Web Application)
WebGoat (OWASP Training Platform)
Mutillidae II
bWAPP (Buggy Web Application)
VulnHub Virtual Machines

Prohibited Testing
NEVER test against:

Production websites without permission
Government or military systems
Educational institutions without explicit authorization
Any system you don't own or lack written permission to test

🐛 Troubleshooting
Common Issues
SSL Certificate Errors
bash# Issue: SSL certificate verification fails
# Solution: Add --no-verify flag (development only)
requests.get(url, verify=False)
Connection Timeouts
bash# Issue: Slow responses cause timeouts
# Solution: Increase timeout values
scanner.session.timeout = 30  # seconds
Rate Limiting
bash# Issue: Target implements rate limiting
# Solution: Add delays between requests
import time
time.sleep(1)  # 1 second delay
Memory Usage
bash# Issue: High memory usage on large sites
# Solution: Limit concurrent requests
# Implement request queuing system
Debug Mode
bash# Enable maximum verbosity
python3 web_security_scanner.py -v https://example.com

# Check specific vulnerability type
# Modify source to test individual functions
🔧 Development & Contribution
Code Structure
web_security_scanner.py
├── WebSecurityScanner class
│   ├── __init__() - Initialize scanner
│   ├── scan_xss() - XSS vulnerability testing
│   ├── scan_sql_injection() - SQL injection detection
│   ├── scan_directory_traversal() - Path traversal testing
│   ├── security_headers_check() - Header analysis
│   └── generate_report() - Report creation
└── main() - CLI interface
Adding New Vulnerability Tests
pythondef scan_new_vulnerability(self, target_url):
    """Template for new vulnerability tests"""
    vulnerabilities = []
    
    # Test implementation
    # ...
    
    return vulnerabilities
Extending Report Formats
pythondef generate_custom_report(self, results):
    """Add custom report formats"""
    # Implementation for PDF, XML, etc.
    pass
📈 Performance Metrics
Typical Scan Performance

Small website (1-5 forms): 10-30 seconds
Medium website (5-15 forms): 30-90 seconds
Large website (15+ forms): 2-5 minutes
Memory usage: 20-50 MB typical
Network requests: 50-200 per scan

Optimization Tips
python# Reduce scan time:
1. Use --no-forms for header-only testing
2. Implement custom timeout values
3. Skip unnecessary checks with --no-robots
4. Focus on specific vulnerability types
📚 Learning Resources
Web Security Fundamentals

OWASP Top 10: https://owasp.org/www-project-top-ten/
OWASP Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
PortSwigger Academy: https://portswigger.net/web-security

Tool Development

Python Requests Documentation: https://requests.readthedocs.io/
Beautiful Soup Documentation: https://www.crummy.com/software/BeautifulSoup/
Security Tool Development: https://github.com/topics/security-tools

Practice Platforms

TryHackMe: Web application security rooms
HackTheBox: Web challenge machines
PentesterLab: Web application exercises

📄 License & Disclaimer
License
MIT License - See LICENSE file for details
Disclaimer
This tool is provided for educational and authorized testing purposes only. The authors are not responsible for any misuse or damage caused by this program. Users are responsible for complying with applicable laws and obtaining proper authorization before testing.

🤝 Support & Community
Getting Help

📧 Email: your.email@domain.com
💬 GitHub Issues: Report bugs and request features
🌐 Documentation: Comprehensive guides and examples
👥 Community: Join cybersecurity Discord/forums for support

Contributing
Contributions welcome! Please read CONTRIBUTING.md for guidelines.
