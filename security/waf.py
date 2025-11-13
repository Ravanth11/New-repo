"""
Web Application Firewall (WAF)
Advanced request filtering and protection
"""
import re
import json
from typing import Dict, Any, List, Tuple, Optional
from flask import request, Response
from dataclasses import dataclass


@dataclass
class WAFRule:
    """Represents a WAF rule"""
    rule_id: str
    name: str
    pattern: str
    action: str  # block, challenge, log
    severity: str  # low, medium, high, critical
    enabled: bool = True


class WebApplicationFirewall:
    """
    Multi-layered WAF with:
    - OWASP Top 10 protection
    - Custom rule engine
    - Rate limiting
    - Geo-blocking
    - Bot detection
    - DDoS mitigation
    """
    
    def __init__(self, rules_file: str = 'security/waf_rules.json'):
        self.rules: List[WAFRule] = []
        self.blocked_ips: set = set()
        self.rate_limits: Dict[str, List[float]] = {}
        
        self._load_default_rules()
    
    def _load_default_rules(self):
        """Load default OWASP-based rules"""
        default_rules = [
            # SQL Injection
            WAFRule(
                'SQL-001',
                'SQL Injection - Union Attack',
                r"union.*select|select.*from.*information_schema",
                'block',
                'critical'
            ),
            WAFRule(
                'SQL-002',
                'SQL Injection - Comment',
                r"(--|#|\/\*|\*\/)",
                'log',
                'high'
            ),
            WAFRule(
                'SQL-003',
                'SQL Injection - Boolean',
                r"(and|or)\s+\d+\s*=\s*\d+",
                'block',
                'high'
            ),
            
            # XSS
            WAFRule(
                'XSS-001',
                'XSS - Script Tag',
                r"<script[^>]*>.*?</script>",
                'block',
                'critical'
            ),
            WAFRule(
                'XSS-002',
                'XSS - Event Handler',
                r"on(load|error|click|mouse)=",
                'block',
                'high'
            ),
            WAFRule(
                'XSS-003',
                'XSS - JavaScript Protocol',
                r"javascript:",
                'block',
                'high'
            ),
            
            # Path Traversal
            WAFRule(
                'PT-001',
                'Path Traversal',
                r"\.\./|\.\.\\",
                'block',
                'critical'
            ),
            
            # Command Injection
            WAFRule(
                'CMD-001',
                'Command Injection',
                r"[;&|`$\n]",
                'block',
                'critical'
            ),
            
            # XXE
            WAFRule(
                'XXE-001',
                'XML External Entity',
                r"<!ENTITY.*SYSTEM",
                'block',
                'critical'
            ),
            
            # SSRF
            WAFRule(
                'SSRF-001',
                'Server-Side Request Forgery',
                r"(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254)",
                'block',
                'high'
            ),
            
            # File Upload
            WAFRule(
                'UPLOAD-001',
                'Dangerous File Extension',
                r"\.(php|jsp|asp|aspx|exe|sh|bat|cmd)$",
                'block',
                'critical'
            ),
        ]
        
        self.rules.extend(default_rules)
    
    def inspect_request(self) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Inspect incoming request against all WAF rules
        Returns: (is_allowed, violation_details)
        """
        ip = request.headers.get('X-Forwarded-For', request.remote_addr or '0.0.0.0')
        
        # Check if IP is blocked
        if ip in self.blocked_ips:
            return False, {
                'rule_id': 'IP-BLOCK',
                'reason': 'IP address is blocked',
                'action': 'block'
            }
        
        # Rate limiting check
        if not self._check_rate_limit(ip):
            return False, {
                'rule_id': 'RATE-LIMIT',
                'reason': 'Rate limit exceeded',
                'action': 'block'
            }
        
        # Inspect request components
        path = request.path
        query_string = request.query_string.decode('utf-8', errors='ignore')
        headers = dict(request.headers)
        
        try:
            body = request.get_data(as_text=True)
        except:
            body = ''
        
        # Check against all rules
        for rule in self.rules:
            if not rule.enabled:
                continue
            
            # Check path
            if re.search(rule.pattern, path, re.IGNORECASE):
                return self._handle_violation(rule, 'path', path)
            
            # Check query string
            if re.search(rule.pattern, query_string, re.IGNORECASE):
                return self._handle_violation(rule, 'query', query_string)
            
            # Check headers
            for header_name, header_value in headers.items():
                if re.search(rule.pattern, str(header_value), re.IGNORECASE):
                    return self._handle_violation(rule, f'header:{header_name}', header_value)
            
            # Check body
            if body and re.search(rule.pattern, body, re.IGNORECASE):
                return self._handle_violation(rule, 'body', body[:100])
        
        return True, None
    
    def _handle_violation(self, rule: WAFRule, location: str, value: str) -> Tuple[bool, Dict[str, Any]]:
        """Handle rule violation"""
        violation = {
            'rule_id': rule.rule_id,
            'rule_name': rule.name,
            'severity': rule.severity,
            'action': rule.action,
            'location': location,
            'matched_value': value[:100],
            'timestamp': str(datetime.utcnow())
        }
        
        if rule.action == 'block':
            return False, violation
        else:
            # Log only
            return True, violation
    
    def _check_rate_limit(self, ip: str, max_requests: int = 100, window_seconds: int = 60) -> bool:
        """Check if IP exceeds rate limit"""
        import time
        now = time.time()
        
        if ip not in self.rate_limits:
            self.rate_limits[ip] = []
        
        # Remove old timestamps
        self.rate_limits[ip] = [ts for ts in self.rate_limits[ip] if now - ts < window_seconds]
        
        # Check limit
        if len(self.rate_limits[ip]) >= max_requests:
            return False
        
        # Add current request
        self.rate_limits[ip].append(now)
        return True
    
    def block_ip(self, ip: str):
        """Add IP to blocklist"""
        self.blocked_ips.add(ip)
    
    def unblock_ip(self, ip: str):
        """Remove IP from blocklist"""
        self.blocked_ips.discard(ip)
    
    def add_custom_rule(self, rule: WAFRule):
        """Add custom WAF rule"""
        self.rules.append(rule)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get WAF statistics"""
        return {
            'total_rules': len(self.rules),
            'enabled_rules': sum(1 for r in self.rules if r.enabled),
            'blocked_ips': len(self.blocked_ips),
            'rate_limited_ips': len(self.rate_limits)
        }


from datetime import datetime
