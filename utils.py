"""
Utility functions for API Security Tester
"""

import json
import re
from typing import List, Dict, Any


def save_findings(findings: List[Dict[str, Any]], filename: str):
    """Save findings to a JSON file"""
    with open(filename, 'w') as f:
        json.dump(findings, f, indent=2)


def sanitize_data(data: str) -> str:
    """Sanitize sensitive data in strings"""
    # Remove email addresses
    data = re.sub(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', '[EMAIL]', data)
    
    # Remove phone numbers (various formats)
    data = re.sub(r'(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}', '[PHONE]', data)
    
    # Remove credit card numbers (simple pattern)
    data = re.sub(r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b', '[CREDIT_CARD]', data)
    
    # Remove Aadhaar-like numbers (12 digits)
    data = re.sub(r'\b\d{4}\s?\d{4}\s?\d{4}\b', '[AADHAAR]', data)
    
    # Remove JWT tokens
    data = re.sub(r'eyJ[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*', '[JWT_TOKEN]', data)
    
    # Remove API keys (generic pattern)
    data = re.sub(r'[A-Za-z0-9_]{32,}', '[API_KEY]', data)
    
    # Remove password fields
    data = re.sub(r'(["\']password["\']\s*[:,]\s*["\'][^"\']*)[^"\']*["\']', r'\1[PASSWORD]"', data, flags=re.IGNORECASE)
    
    return data


def is_sensitive_data_present(text: str) -> List[str]:
    """Check if sensitive data patterns are present in text"""
    sensitive_patterns = {
        'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        'phone': r'(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}',
        'credit_card': r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',
        'aadhaar': r'\b\d{4}\s?\d{4}\s?\d{4}\b',
        'jwt_token': r'eyJ[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*',
        'api_key': r'[A-Za-z0-9_]{32,}',
        'password_field': r'["\']password["\']\s*[:,]'
    }
    
    found_patterns = []
    for pattern_name, pattern in sensitive_patterns.items():
        if re.search(pattern, text, re.IGNORECASE):
            found_patterns.append(pattern_name)
    
    return found_patterns


def generate_test_values(param_name: str) -> List[str]:
    """Generate test values for IDOR/BOLA testing based on parameter name"""
    # Common ID parameter names
    id_params = ['id', 'userid', 'user_id', 'orderid', 'order_id', 'accountid', 'account_id']
    
    # Normalize parameter name for comparison
    normalized_param = param_name.lower().replace('-', '_')
    
    if normalized_param in id_params:
        # Return test values for ID parameters
        return ['1', '2', '9999', '0', '-1', 'abc']
    
    # For UUID-like parameters
    uuid_params = ['uuid', 'guid']
    if normalized_param in uuid_params:
        return [
            '123e4567-e89b-12d3-a456-426614174000',
            '00000000-0000-0000-0000-000000000000',
            'invalid-uuid'
        ]
    
    # Default test values
    return ['test', '123', '0']


def create_finding(endpoint: str, test_type: str, severity: str, description: str, 
                  request_sample: str = None, response_sample: str = None) -> Dict[str, Any]:
    """Create a standardized finding object"""
    finding = {
        'endpoint': endpoint,
        'test_type': test_type,
        'severity': severity,
        'description': description
    }
    
    if request_sample:
        finding['request'] = sanitize_data(request_sample)
    
    if response_sample:
        finding['response'] = sanitize_data(response_sample)
    
    return finding