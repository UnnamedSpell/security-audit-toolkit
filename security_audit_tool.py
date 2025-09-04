#!/usr/bin/env python3
"""
Security Audit Toolkit
Author: [UnnamedSpell]
Purpose: Analyze website security headers and check password strength
"""

import re
import hashlib
import requests
import argparse
import json
from urllib.parse import urlparse
import sys

# === Password Auditor Module === #
def check_password_strength(password):
    """Check password against OWASP guidelines"""
    results = {
        'length': len(password) >= 8,
        'uppercase': bool(re.search(r'[A-Z]', password)),
        'lowercase': bool(re.search(r'[a-z]', password)),
        'digit': bool(re.search(r'[0-9]', password)),
        'special': bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};:\\|,.<>\/?]', password)),
        'length_value': len(password)
    }
    
    score = sum([1 for check in results.values() if check is True])
    
    # Rating
    if score >= 5: rating = "Strong"
    elif score >= 3: rating = "Medium" 
    else: rating = "Weak"
    
    return results, score, rating

def check_password_breach(password):
    """Check password against HaveIBeenPwned database"""
    try:
        # Create SHA1 hash
        sha1password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1password[:5], sha1password[5:]
        
        # API request
        response = requests.get(f'https://api.pwnedpasswords.com/range/{prefix}')
        
        # Check if our suffix is in the response
        for line in response.text.splitlines():
            if line.startswith(suffix):
                count = int(line.split(':')[1])
                return True, count
                
        return False, 0
        
    except Exception as e:
        print(f"[-] Error checking breach database: {e}")
        return False, 0

# === Security Headers Analyzer Module === #
SECURITY_HEADERS = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Content-Type-Options',
    'X-Frame-Options',
    'X-XSS-Protection',
    'Referrer-Policy',
    'Permissions-Policy',
    'X-Permitted-Cross-Domain-Policies'
]

HEADER_DESCRIPTIONS = {
    'Strict-Transport-Security': 'Forces HTTPS connections',
    'Content-Security-Policy': 'Prevents XSS attacks',
    'X-Content-Type-Options': 'Prevents MIME type sniffing',
    'X-Frame-Options': 'Prevents clickjacking',
    'X-XSS-Protection': 'Enables XSS protection in older browsers',
    'Referrer-Policy': 'Controls referrer information',
    'Permissions-Policy': 'Controls browser features access',
    'X-Permitted-Cross-Domain-Policies': 'Controls cross-domain policies'
}

def analyze_headers(url):
    """Analyze security headers of a website"""
    try:
        # Add https if not present
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Make request
        response = requests.get(url, timeout=10, allow_redirects=True)
        headers = response.headers
        
        results = {}
        for header in SECURITY_HEADERS:
            if header in headers:
                results[header] = {
                    'present': True,
                    'value': headers[header],
                    'description': HEADER_DESCRIPTIONS.get(header, '')
                }
            else:
                results[header] = {
                    'present': False,
                    'value': None,
                    'description': HEADER_DESCRIPTIONS.get(header, '')
                }
        
        return results, response.status_code
        
    except requests.exceptions.RequestException as e:
        print(f"[-] Error connecting to {url}: {e}")
        return None, None

# === Main Function === #
def main():
    parser = argparse.ArgumentParser(description="Security Audit Toolkit")
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Password audit command
    pass_parser = subparsers.add_parser('password', help='Check password strength')
    pass_parser.add_argument('password', help='Password to check')
    pass_parser.add_argument('--breach', action='store_true', help='Check against breach database')
    
    # Headers audit command  
    headers_parser = subparsers.add_parser('headers', help='Analyze security headers')
    headers_parser.add_argument('url', help='URL to analyze')
    headers_parser.add_argument('--json', action='store_true', help='Output in JSON format')
    
    args = parser.parse_args()
    
    if args.command == 'password':
        # Password analysis
        results, score, rating = check_password_strength(args.password)
        
        print(f"\n🔐 Password Analysis for: {args.password}")
        print("=" * 50)
        print(f"Length: {results['length_value']} characters {'✅' if results['length'] else '❌'}")
        print(f"Uppercase: {'✅' if results['uppercase'] else '❌'}")
        print(f"Lowercase: {'✅' if results['lowercase'] else '❌'}")
        print(f"Digits: {'✅' if results['digit'] else '❌'}")
        print(f"Special chars: {'✅' if results['special'] else '❌'}")
        print(f"\nOverall strength: {rating} ({score}/5)")
        
        if args.breach:
            breached, count = check_password_breach(args.password)
            if breached:
                print(f"🚨 CRITICAL: Password found in {count} data breaches!")
            else:
                print("✅ Password not found in known breaches")
    
    elif args.command == 'headers':
        # Headers analysis
        results, status_code = analyze_headers(args.url)
        
        if results:
            if args.json:
                print(json.dumps(results, indent=2))
            else:
                print(f"\n🌐 Security Headers Analysis for: {args.url}")
                print(f"Status Code: {status_code}")
                print("=" * 60)
                
                present_count = sum(1 for h in results.values() if h['present'])
                total_count = len(SECURITY_HEADERS)
                
                print(f"Security Headers: {present_count}/{total_count} present")
                print("-" * 40)
                
                for header, data in results.items():
                    status = "✅ PRESENT" if data['present'] else "❌ MISSING"
                    print(f"{header}: {status}")
                    if data['present']:
                        print(f"  Value: {data['value']}")
                    print(f"  Purpose: {data['description']}")
                    print()
    
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
