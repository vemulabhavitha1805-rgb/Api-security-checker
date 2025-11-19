#!/usr/bin/env python3
"""
Main API Security Tester Application
Tests APIs for common security vulnerabilities based on OWASP API Top 10
"""

import argparse
import json
import sys
from pathlib import Path

from parser import OpenAPIParser
from testers.idor import IDORTester
from testers.auth import AuthTester
from testers.ratelimit import RateLimitTester
from testers.sensitive import SensitiveDataTester
from utils import save_findings


def load_openapi_spec(spec_path):
    """Load OpenAPI specification from file or URL"""
    if spec_path.startswith('http'):
        import requests
        response = requests.get(spec_path)
        response.raise_for_status()
        return response.json()
    else:
        with open(spec_path, 'r') as f:
            return json.load(f)


def main():
    parser = argparse.ArgumentParser(description='API Security Tester')
    parser.add_argument('--spec', required=True, 
                       help='Path to OpenAPI spec file or URL')
    parser.add_argument('--output', default='findings.json',
                       help='Output file for findings (JSON)')
    parser.add_argument('--live', action='store_true',
                       help='Perform live HTTP requests instead of simulated responses')
    
    args = parser.parse_args()
    
    try:
        # Load and parse OpenAPI spec
        spec_data = load_openapi_spec(args.spec)
        parser_obj = OpenAPIParser(spec_data)
        endpoints = parser_obj.parse_endpoints()
        
        # Initialize testers (pass live flag to enable real HTTP requests)
        idor_tester = IDORTester(live=args.live)
        auth_tester = AuthTester(live=args.live)
        rate_tester = RateLimitTester(live=args.live)
        sensitive_tester = SensitiveDataTester(live=args.live)
        
        # Run tests
        all_findings = []
        
        print("Testing for IDOR/BOLA vulnerabilities...")
        idor_findings = idor_tester.test(endpoints)
        all_findings.extend(idor_findings)
        
        print("Testing for weak authentication...")
        auth_findings = auth_tester.test(endpoints)
        all_findings.extend(auth_findings)
        
        print("Testing for rate limiting bypass...")
        rate_findings = rate_tester.test(endpoints)
        all_findings.extend(rate_findings)
        
        print("Testing for sensitive data exposure...")
        sensitive_findings = sensitive_tester.test(endpoints)
        all_findings.extend(sensitive_findings)
        
        # Save findings
        save_findings(all_findings, args.output)
        print(f"Testing complete. Results saved to {args.output}")
        
        # Generate human-readable report
        generate_report(all_findings)
        
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def generate_report(findings):
    """Generate a human-readable report"""
    print("\n=== SECURITY FINDINGS REPORT ===")
    
    if not findings:
        print("No security issues found.")
        return
    
    # Group findings by severity
    critical = [f for f in findings if f.get('severity') == 'CRITICAL']
    high = [f for f in findings if f.get('severity') == 'HIGH']
    medium = [f for f in findings if f.get('severity') == 'MEDIUM']
    low = [f for f in findings if f.get('severity') == 'LOW']
    
    def print_findings(findings_list, severity):
        if findings_list:
            print(f"\n{severity} Issues:")
            for i, finding in enumerate(findings_list, 1):
                print(f"  {i}. Endpoint: {finding.get('endpoint', 'N/A')}")
                print(f"     Test: {finding.get('test_type', 'N/A')}")
                print(f"     Description: {finding.get('description', 'N/A')}")
                if 'request' in finding:
                    print(f"     Sample Request: {finding['request']}")
                if 'response' in finding:
                    print(f"     Sample Response: {finding['response']}")
                print()
    
    print_findings(critical, "CRITICAL")
    print_findings(high, "HIGH")
    print_findings(medium, "MEDIUM")
    print_findings(low, "LOW")


if __name__ == "__main__":
    main()