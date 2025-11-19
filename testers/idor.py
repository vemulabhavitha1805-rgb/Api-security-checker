"""
IDOR/BOLA (Insecure Direct Object References/Broken Object Level Authorization) Tester
"""

import requests
import uuid
from typing import List, Dict, Any
from utils import generate_test_values, create_finding
from parser import extract_path_params


class IDORTester:
    def __init__(self):
        self.findings = []
        self.live = False
    def __init__(self, live: bool = False):
        self.findings = []
        self.live = live
    
    def test(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Test for IDOR/BOLA vulnerabilities
        """
        self.findings = []
        
        for endpoint in endpoints:
            self._test_endpoint(endpoint)
        
        return self.findings
    
    def _test_endpoint(self, endpoint: Dict[str, Any]):
        """
        Test a single endpoint for IDOR/BOLA
        """
        path = endpoint['path']
        method = endpoint['method']
        
        # Extract path parameters
        path_params = extract_path_params(path)
        
        if not path_params:
            # No path parameters to test
            return
        
        # Check if this endpoint has path parameters that might be vulnerable
        for param_name in path_params:
            self._test_idor_for_param(endpoint, param_name)
    
    def _test_idor_for_param(self, endpoint: Dict[str, Any], param_name: str):
        """
        Test IDOR for a specific parameter
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Generate test values for this parameter
        test_values = generate_test_values(param_name)
        
        # Store responses for comparison
        responses = {}
        
        # Test each value
        for value in test_values:
            # Replace parameter in path
            test_path = path.replace(f'{{{param_name}}}', str(value))
            
            try:
                # Make request
                url = f"{base_url}{test_path}"
                if self.live:
                    resp = self._make_request(method, url, endpoint)
                    response_status = getattr(resp, 'status_code', None)
                    response_content = getattr(resp, 'text', '')
                else:
                    # Simulated response for demo environment
                    response_status = 200
                    response_content = '{"id": "' + str(value) + '", "data": "sensitive_data_' + str(value) + '"}'

                responses[value] = {
                    'status': response_status,
                    'content': response_content
                }

            except Exception as e:
                # Log error but continue testing
                print(f"Error testing {url}: {e}")
                continue
        
        # Compare responses to detect IDOR
        self._analyze_responses(endpoint, param_name, responses)
    
    def _make_request(self, method: str, url: str, endpoint: Dict[str, Any]):
        """
        Make HTTP request (placeholder implementation)
        """
        # In a real implementation, you would:
        # 1. Handle authentication if required
        # 2. Add headers from the spec
        # 3. Add request body if needed
        # 4. Make the actual HTTP request
        
        headers = {}
        # Add authentication if specified in the endpoint
        # This is a simplified placeholder
        return requests.request(method, url, headers=headers)
    
    def _analyze_responses(self, endpoint: Dict[str, Any], param_name: str, 
                          responses: Dict[str, Dict[str, Any]]):
        """
        Analyze responses to detect potential IDOR
        """
        # Simple analysis: if we get successful responses with different content
        # for different IDs, it might indicate IDOR
        
        unique_contents = set()
        successful_responses = 0
        
        for value, response in responses.items():
            if response['status'] == 200:
                successful_responses += 1
                unique_contents.add(response['content'])
        
        # If we got successful responses with varying content, flag as potential IDOR
        if successful_responses > 1 and len(unique_contents) > 1:
            finding = create_finding(
                endpoint=f"{endpoint['method']} {endpoint['path']}",
                test_type="IDOR/BOLA",
                severity="HIGH",
                description=f"Potential IDOR/BOLA vulnerability detected for parameter '{param_name}'. "
                           f"Different responses received for different parameter values.",
                request_sample=f"{endpoint['method']} {endpoint['base_url']}{endpoint['path'].replace('{'+param_name+'}', '<TEST_VALUE>')}",
                response_sample=str(list(responses.values())[0]['content']) if responses else None
            )
            self.findings.append(finding)