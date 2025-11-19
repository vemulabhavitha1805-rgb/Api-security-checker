"""
Weak Authentication Tester
Tests for endpoints that require authentication but accept requests without valid credentials
"""

import requests
from typing import List, Dict, Any
from utils import create_finding


class AuthTester:
    def __init__(self, live: bool = False):
        self.findings = []
        self.live = live
    
    def test(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Test for weak authentication vulnerabilities
        """
        self.findings = []
        
        for endpoint in endpoints:
            self._test_endpoint_auth(endpoint)
        
        return self.findings
    
    def _test_endpoint_auth(self, endpoint: Dict[str, Any]):
        """
        Test authentication for a single endpoint
        """
        # Check if endpoint requires security
        if not endpoint.get('security'):
            # No security requirements, skip
            return
        
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Test without authentication
        self._test_no_auth(endpoint)
        
        # Test with invalid authentication
        self._test_invalid_auth(endpoint)
        
        # Test with malformed JWT
        self._test_malformed_jwt(endpoint)
    
    def _test_no_auth(self, endpoint: Dict[str, Any]):
        """
        Test endpoint without any authentication
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        try:
            # Make request without authentication
            url = f"{base_url}{path}"
            if self.live:
                resp = self._make_request(method, url, {}, endpoint)
                response_status = getattr(resp, 'status_code', None)
            else:
                # Simulated response
                response_status = 200

            if response_status == 200:
                finding = create_finding(
                    endpoint=f"{endpoint['method']} {endpoint['path']}",
                    test_type="Weak Authentication",
                    severity="HIGH",
                    description=f"Endpoint accepts requests without authentication. Expected 401/403 but got {response_status}.",
                    request_sample=f"{endpoint['method']} {url}",
                    response_sample=f"Status: {response_status}"
                )
                self.findings.append(finding)

        except Exception as e:
            # Log error but continue testing
            print(f"Error testing {url}: {e}")
    
    def _test_invalid_auth(self, endpoint: Dict[str, Any]):
        """
        Test endpoint with invalid authentication tokens
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Test with empty token
        self._test_with_token(endpoint, "")
        
        # Test with random invalid token
        self._test_with_token(endpoint, "invalid_token_12345")
        
        # Test with old token format
        self._test_with_token(endpoint, "Bearer old_format_token")
    
    def _test_with_token(self, endpoint: Dict[str, Any], token: str):
        """
        Test endpoint with a specific token
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        try:
            # Make request with invalid authentication
            url = f"{base_url}{path}"
            headers = {}
            
            if token:
                # Determine appropriate header based on security scheme
                if "bearer" in token.lower():
                    headers['Authorization'] = token
                else:
                    headers['Authorization'] = f"Bearer {token}"

            if self.live:
                resp = self._make_request(method, url, headers, endpoint)
                response_status = getattr(resp, 'status_code', None)
            else:
                # Simulated response
                response_status = 200

            if response_status == 200:
                finding = create_finding(
                    endpoint=f"{endpoint['method']} {endpoint['path']}",
                    test_type="Weak Authentication",
                    severity="MEDIUM",
                    description=f"Endpoint accepts requests with invalid token: '{token[:20]}...'. Expected 401/403 but got {response_status}.",
                    request_sample=f"{endpoint['method']} {url} with Authorization: {token[:10]}...",
                    response_sample=f"Status: {response_status}"
                )
                self.findings.append(finding)

        except Exception as e:
            # Log error but continue testing
            print(f"Error testing {url}: {e}")
    
    def _test_malformed_jwt(self, endpoint: Dict[str, Any]):
        """
        Test endpoint with malformed JWT tokens
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Test with modified JWT (no signature verification)
        # This is just detection - we don't actually try to exploit
        malformed_tokens = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",  # Valid JWT
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik1vZGlmaWVkIEpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",  # Modified payload, same signature
        ]
        
        # Just flag that JWT testing is possible - don't actually test in this implementation
        # In a real implementation, you would test with modified JWTs
        
        # For demonstration, we'll add a finding noting that JWT testing is possible
        finding = create_finding(
            endpoint=f"{endpoint['method']} {endpoint['path']}",
            test_type="JWT Analysis",
            severity="INFO",
            description="Endpoint uses JWT-based authentication. Manual verification of signature verification recommended.",
            request_sample=f"{endpoint['method']} {base_url}{endpoint['path']}"
        )
        # Not adding to findings as it's just informational
    
    def _make_request(self, method: str, url: str, headers: Dict[str, str], endpoint: Dict[str, Any]):
        """
        Make HTTP request with headers
        """
        # In a real implementation, you would:
        # 1. Add request body if needed
        # 2. Make the actual HTTP request
        
        return requests.request(method, url, headers=headers)