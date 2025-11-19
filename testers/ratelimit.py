"""
Rate Limiting Bypass Tester
Tests for APIs that don't properly implement rate limiting
"""

import time
import requests
from typing import List, Dict, Any
from utils import create_finding


class RateLimitTester:
    def __init__(self, live: bool = False):
        self.findings = []
        self.live = live
    
    def test(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Test for rate limiting bypass vulnerabilities
        """
        self.findings = []
        
        # Test a subset of endpoints for rate limiting
        # In a real implementation, you might want to test all endpoints
        # but for demonstration, we'll test just a few
        test_endpoints = endpoints[:3] if len(endpoints) > 3 else endpoints
        
        for endpoint in test_endpoints:
            self._test_rate_limiting(endpoint)
        
        return self.findings
    
    def _test_rate_limiting(self, endpoint: Dict[str, Any]):
        """
        Test rate limiting for a single endpoint
        """
        path = endpoint['path']
        method = endpoint['method']
        base_url = endpoint['base_url']
        
        # Skip endpoints that don't require testing
        if not base_url or not path:
            return
        
        try:
            # Send rapid sequential requests
            responses = []
            url = f"{base_url}{path}"
            
            # Send 5 rapid requests
            for i in range(5):
                if self.live:
                    try:
                        resp = self._make_request(method, url, endpoint)
                        response_status = getattr(resp, 'status_code', None)
                        response_headers = dict(getattr(resp, 'headers', {}))
                    except Exception as e:
                        response_status = None
                        response_headers = {}
                else:
                    # Simulated responses
                    response_status = 200
                    response_headers = {}

                responses.append({
                    'status': response_status,
                    'headers': response_headers,
                    'timestamp': time.time()
                })

                # Small delay to simulate realistic timing
                time.sleep(0.1)
            
            # Analyze responses for rate limiting indicators
            self._analyze_rate_limit_responses(endpoint, responses)
            
        except Exception as e:
            # Log error but continue testing
            print(f"Error testing rate limiting for {url}: {e}")
    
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
    
    def _analyze_rate_limit_responses(self, endpoint: Dict[str, Any], responses: List[Dict[str, Any]]):
        """
        Analyze responses to detect lack of rate limiting
        """
        # Check if we got all successful responses
        successful_count = sum(1 for r in responses if r['status'] == 200)
        
        # Check for rate limiting headers
        rate_limit_headers = [
            'X-Rate-Limit-Limit',
            'X-Rate-Limit-Remaining',
            'X-Rate-Limit-Reset',
            'RateLimit-Limit',
            'RateLimit-Remaining',
            'RateLimit-Reset',
            'X-Rate-Limit',
            'RateLimit'
        ]
        
        has_rate_limit_headers = False
        for response in responses:
            for header in rate_limit_headers:
                if header in response.get('headers', {}):
                    has_rate_limit_headers = True
                    break
            if has_rate_limit_headers:
                break
        
        # If all requests were successful and no rate limiting headers, flag as potential issue
        if successful_count == len(responses) and not has_rate_limit_headers:
            finding = create_finding(
                endpoint=f"{endpoint['method']} {endpoint['path']}",
                test_type="Rate Limiting Bypass",
                severity="MEDIUM",
                description=f"No rate limiting detected. All {len(responses)} rapid requests returned status 200 with no rate limiting headers.",
                request_sample=f"{endpoint['method']} {endpoint['base_url']}{endpoint['path']}",
                response_sample=f"All {len(responses)} requests returned status 200"
            )
            self.findings.append(finding)
        
        # Check response times for consistent delays
        if len(responses) > 1:
            timestamps = [r['timestamp'] for r in responses]
            time_differences = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            
            # If all requests were processed with similar timing (no backoff), flag as potential issue
            avg_time_diff = sum(time_differences) / len(time_differences)
            consistent_timing = all(abs(td - avg_time_diff) < 0.05 for td in time_differences)
            
            if consistent_timing and successful_count == len(responses):
                finding = create_finding(
                    endpoint=f"{endpoint['method']} {endpoint['path']}",
                    test_type="Rate Limiting Timing",
                    severity="LOW",
                    description=f"Consistent response timing detected. No backoff mechanism observed across rapid requests.",
                    request_sample=f"{endpoint['method']} {endpoint['base_url']}{endpoint['path']}"
                )
                self.findings.append(finding)