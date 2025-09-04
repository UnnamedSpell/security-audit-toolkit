# Security Audit Toolkit 🔒

Professional security assessment tool for analyzing web security headers and password strength. Designed for penetration testers and security auditors.

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macOS-lightgrey)

## 🌟 Features

- ✅ **Password Strength Analysis** - Comprehensive OWASP compliance checking
- ✅ **Breach Database Integration** - Real-time check against HaveIBeenPwned database
- ✅ **Security Headers Audit** - Analysis of 8+ critical security headers
- ✅ **Professional Reporting** - JSON format output for penetration test reports
- ✅ **CLI Interface** - Easy-to-use command-line tool for security professionals
- ✅ **Multi-platform** - Works on Windows, Linux, and macOS

## 📦 Installation

### Method 1: From Source
```bash
# Clone the repository
git clone https://github.com/yourusername/security-audit-toolkit.git
cd security-audit-toolkit

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
.\venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

Method 2: Pip Install

pip install security-audit-toolkit




🚀 Quick Start

Password Analysis
# Basic password strength check
python security_audit_tool.py password "YourPassword123!"

# Check password against breach database
python security_audit_tool.py password --breach "weakpassword123"

Website Security Audit
# Analyze security headers of a website
python security_audit_tool.py headers https://example.com

# Export results to JSON format
python security_audit_tool.py headers github.com --json


Usage Examples

Comprehensive Password Audit

# Check password with all features
python security_audit_tool.py password "Secure@Pass123" --breach

# Output:
# 🔐 Password Analysis for: Secure@Pass123
# ==================================================
# Length: 12 characters ✅
# Uppercase: ✅
# Lowercase: ✅
# Digits: ✅
# Special chars: ✅
# 
# Overall strength: Strong (5/5)
# ✅ Password not found in known breaches

Professional Security Assessment

# Analyze multiple security headers
python security_audit_tool.py headers https://banking-site.com --json > security_report.json

# Sample output includes:
# - Header presence and values
# - Security score (0-8)
# - Recommendations for improvement


🔧 Supported Security Headers


Header	Purpose	Importance
Strict-Transport-Security	Forces HTTPS connections	🔴 Critical
Content-Security-Policy	Prevents XSS attacks	🔴 Critical
X-Content-Type-Options	Prevents MIME sniffing	🟠 High
X-Frame-Options	Prevents clickjacking	🟠 High
X-XSS-Protection	Enables XSS protection	🟠 High
Referrer-Policy	Controls referrer information	🟡 Medium
Permissions-Policy	Controls browser features	🟡 Medium
X-Permitted-Cross-Domain-Policies	Cross-domain policies	🟢 Low


🎯 Password Validation Criteria
Length: Minimum 8 characters (OWASP standard)

Complexity: Upper/lowercase letters, digits, special characters

Breach Check: Verification against 11+ billion known compromised passwords

Scoring: 0-5 point system with strength rating (Weak/Medium/Strong)


📊 Output Formats
Console Output

🌐 Security Headers Analysis for: https://example.com
Status Code: 200
============================================================
Security Headers: 5/8 present
----------------------------------------
Strict-Transport-Security: ✅ PRESENT
  Value: max-age=31536000; includeSubDomains
  Purpose: Forces HTTPS connections

Content-Security-Policy: ❌ MISSING
  Purpose: Prevents XSS attacks


  JSON Export

  {
  "target": "https://example.com",
  "scan_date": "2024-01-15T14:30:22.123456",
  "security_headers_score": 5,
  "headers": {
    "Strict-Transport-Security": {
      "present": true,
      "value": "max-age=31536000; includeSubDomains",
      "description": "Forces HTTPS connections"
    }
  }
}



⚠️ Ethical Use Warning
Important: This tool is designed for legitimate security assessment purposes only.

✅ Test websites you own or have explicit permission to assess

✅ Use for educational purposes and security research

✅ Comply with all applicable laws and regulations

❌ Do not test websites without authorization

❌ Do not use for malicious purposes

❌ Do not violate terms of service

The authors are not responsible for misuse of this tool.