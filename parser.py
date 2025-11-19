"""
OpenAPI/Swagger Parser
Parses OpenAPI specifications to extract endpoints, parameters, methods, and auth requirements
"""

import re
from typing import Dict, List, Any


class OpenAPIParser:
    def __init__(self, spec: Dict[str, Any]):
        self.spec = spec
        self.endpoints = []
    
    def parse_endpoints(self) -> List[Dict[str, Any]]:
        """
        Parse endpoints from OpenAPI spec
        Returns a list of endpoint dictionaries with:
        - path
        - method
        - parameters
        - security requirements
        - request body schema
        """
        endpoints = []
        
        # Get base URL
        base_url = self._get_base_url()
        
        # Parse paths
        paths = self.spec.get('paths', {})
        for path, path_item in paths.items():
            # For each HTTP method in the path item
            for method in ['get', 'post', 'put', 'delete', 'patch', 'head', 'options']:
                if method in path_item:
                    operation = path_item[method]
                    endpoint = self._parse_endpoint(path, method, operation, base_url)
                    endpoints.append(endpoint)
        
        return endpoints
    
    def _get_base_url(self) -> str:
        """Extract base URL from OpenAPI spec"""
        # Try to get from servers array
        servers = self.spec.get('servers', [])
        if servers:
            return servers[0].get('url', '')
        
        # Fallback to OpenAPI 2.0 host/schemes
        host = self.spec.get('host', '')
        schemes = self.spec.get('schemes', ['https'])
        base_path = self.spec.get('basePath', '')
        
        if host:
            return f"{schemes[0]}://{host}{base_path}"
        
        return ""
    
    def _parse_endpoint(self, path: str, method: str, operation: Dict[str, Any], base_url: str) -> Dict[str, Any]:
        """Parse a single endpoint"""
        endpoint = {
            'path': path,
            'method': method.upper(),
            'base_url': base_url,
            'parameters': [],
            'security': [],
            'request_body': None
        }
        
        # Parse parameters
        parameters = operation.get('parameters', [])
        # Also include path-level parameters
        path_parameters = self.spec.get('paths', {}).get(path, {}).get('parameters', [])
        all_parameters = path_parameters + parameters
        
        for param in all_parameters:
            parsed_param = self._parse_parameter(param)
            endpoint['parameters'].append(parsed_param)
        
        # Parse security requirements
        security = operation.get('security', [])
        if security:
            endpoint['security'] = security
        else:
            # Check for global security requirements
            global_security = self.spec.get('security', [])
            endpoint['security'] = global_security
        
        # Parse request body (OpenAPI 3.x)
        request_body = operation.get('requestBody')
        if request_body:
            endpoint['request_body'] = self._parse_request_body(request_body)
        # Parse request body (Swagger 2.0)
        elif method.lower() in ['post', 'put', 'patch']:
            parameters_with_body = [p for p in all_parameters if p.get('in') == 'body']
            if parameters_with_body:
                endpoint['request_body'] = self._parse_body_parameter(parameters_with_body[0])
        
        return endpoint
    
    def _parse_parameter(self, param: Dict[str, Any]) -> Dict[str, Any]:
        """Parse a parameter"""
        # Handle $ref references
        if '$ref' in param:
            # In a full implementation, we would resolve the reference
            # For now, we'll just return a simplified version
            return {'$ref': param['$ref']}
        
        parsed = {
            'name': param.get('name'),
            'in': param.get('in'),  # path, query, header, cookie
            'required': param.get('required', False),
            'schema': param.get('schema', {}),
            'type': param.get('type')  # Swagger 2.0
        }
        
        return parsed
    
    def _parse_request_body(self, request_body: Dict[str, Any]) -> Dict[str, Any]:
        """Parse OpenAPI 3.x request body"""
        parsed = {
            'required': request_body.get('required', False),
            'content': {}
        }
        
        content = request_body.get('content', {})
        for media_type, media_type_obj in content.items():
            schema = media_type_obj.get('schema', {})
            parsed['content'][media_type] = {
                'schema': schema
            }
        
        return parsed
    
    def _parse_body_parameter(self, param: Dict[str, Any]) -> Dict[str, Any]:
        """Parse Swagger 2.0 body parameter"""
        parsed = {
            'required': param.get('required', False),
            'schema': param.get('schema', {})
        }
        return parsed


def extract_path_params(path: str) -> List[str]:
    """Extract parameter names from a path like /users/{userId}/orders/{orderId}"""
    return re.findall(r'\{([^}]+)\}', path)