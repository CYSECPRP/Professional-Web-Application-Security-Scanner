#!/bin/bash
# Web Security Scanner - Usage Examples

echo "🔒 Web Security Scanner - Example Usage"
echo "======================================"

echo "
1. Basic scan of vulnerable test site:
python3 ../web_security_scanner.py http://testphp.vulnweb.com/

2. Comprehensive scan with HTML report:
python3 ../web_security_scanner.py -v -f html -o report.html https://demo.testfire.net/

3. Quick header-only security assessment:
python3 ../web_security_scanner.py --no-forms https://example.com

4. API endpoint security testing:
python3 ../web_security_scanner.py --no-forms --no-robots https://api.github.com

5. Verbose scan with custom output:
python3 ../web_security_scanner.py -v -o custom_scan.json http://vulnerable-site.com
"

echo "⚠️  REMEMBER: Only test sites you own or have explicit permission to test!"
echo "✅ Safe practice targets: testphp.vulnweb.com, demo.testfire.net"
