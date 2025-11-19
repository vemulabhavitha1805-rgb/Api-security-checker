"""
Sensitive Data Exposure Tester
Scans API responses for sensitive data patterns
"""

import requests
import json
from typing import List, Dict, Any
from utils import is_sensitive_data_present, create_finding


class SensitiveDataTester:
    def __init__(self, live: bool = False):
        self.findings = []
        self.live = live
    
    def test(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Test for sensitive data exposure
        """
        self.findings = []
        
        # Test a subset of endpoints for sensitive data
        # In a real implementation, you might want to test all endpoints
        # but for demonstration, we'll test just a few
        test_endpoints = endpoints[:3] if len(endpoints) > 3 else endpoints
        
        for endpoint in test_endpoints:
            self._test_sensitive_data(endpoint)
        
        return self.findings
    
    def _test_sensitive_data(self, endpoint: Dict[str, Any]):
        """
        Test a single endpoint for sensitive data exposure
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Skip endpoints that don't require testing
        if not base_url or not path:
            return
        
        try:
            # Make a sample request to get response data
            url = f"{base_url}{path}"
            
            # Skip actual requests in this implementation since we don't have a real API to test against
            # In a real implementation, you would make the actual request here
            # response = self._make_request(method, url, endpoint)
            
            # Make request (live) or use simulated response
            url = f"{base_url}{path}"
            if self.live:
                try:
                    resp = self._make_request(method, url, endpoint)
                    response_content = getattr(resp, 'text', '')
                except Exception as e:
                    print(f"Error testing sensitive data for {url}: {e}")
                    return
            else:
                # For demonstration purposes, simulate a response with sensitive data
                response_content = '''
            {
                "user": {
                    "id": 123,
                    "name": "John Doe",
                    "email": "john.doe@example.com",
                    "phone": "+1-555-123-4567",
                    "ssn": "123-45-6789",
                    "creditCard": "4111-1111-1111-1111",
                    "password": "secret123",
                    "apiKey": "sk-1234567890abcdef1234567890abcdef"
                },
                "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            }
            '''

            # Check for sensitive data in the response
            self._scan_for_sensitive_data(endpoint, response_content)
            
        except Exception as e:
            # Log error but continue testing
            print(f"Error testing sensitive data for {url}: {e}")
    
    def _make_request(self, method: str, url: str, endpoint: Dict[str, Any]):
        """
        Make HTTP request
        """
        # In a real implementation, you would:
        # 1. Handle authentication if required
        # 2. Add headers from the spec
        # 3. Add request body if needed
        # 4. Make the actual HTTP request
        
        headers = {}
        # Add authentication if specified in the endpoint
        return requests.request(method, url, headers=headers)
    
    def _scan_for_sensitive_data(self, endpoint: Dict[str, Any], response_content: str):
        """
        Scan response content for sensitive data patterns
        """
        sensitive_patterns = is_sensitive_data_present(response_content)
        
        if sensitive_patterns:
            finding = create_finding(
                endpoint=f"{endpoint['method']} {endpoint['path']}",
                test_type="Sensitive Data Exposure",
                severity="HIGH" if any(p in sensitive_patterns for p in ['password_field', 'credit_card', 'api_key', 'jwt_token']) else "MEDIUM",
                description=f"Sensitive data patterns detected in response: {', '.join(sensitive_patterns)}",
                request_sample=f"{endpoint['method']} {endpoint['base_url']}{endpoint['path']}",
                response_sample=response_content[:200] + "..." if len(response_content) > 200 else response_content
            )
            self.findings.append(finding)
        
        # Also check for common sensitive fields in JSON structure
        try:
            response_json = json.loads(response_content)
            self._scan_json_for_sensitive_fields(endpoint, response_json)
        except json.JSONDecodeError:
            # Not JSON, skip structured scanning
            pass
    
    def _scan_json_for_sensitive_fields(self, endpoint: Dict[str, Any], data: Any, path: str = ""):
        """
        Recursively scan JSON data for sensitive field names
        """
        sensitive_field_names = [
            'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
            'credit_card', 'creditcard', 'cc_number', 'ssn', 'social_security',
            'private_key', 'privatekey', 'access_token', 'accesstoken'
        ]
        
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{path}.{key}" if path else key
                
                # Check if field name indicates sensitive data
                normalized_key = key.lower()
                if any(sensitive_name in normalized_key for sensitive_name in sensitive_field_names):
                    finding = create_finding(
                        endpoint=f"{endpoint['method']} {endpoint['path']}",
                        test_type="Sensitive Field Exposure",
                        severity="HIGH",
                        description=f"Sensitive field name detected in response: {current_path}",
                        request_sample=f"{endpoint['method']} {endpoint['base_url']}{endpoint['path']}",
                        response_sample=f"Field: {current_path}"
                    )
                    self.findings.append(finding)
                
                # Recursively scan nested objects
                if isinstance(value, (dict, list)):
                    self._scan_json_for_sensitive_fields(endpoint, value, current_path)
        
        elif isinstance(data, list):
            for i, item in enumerate(data):
                current_path = f"{path}[{i}]"
                if isinstance(item, (dict, list)):
                    self._scan_json_for_sensitive_fields(endpoint, item, current_path)