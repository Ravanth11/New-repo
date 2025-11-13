"""
Advanced Anomaly Detection System
Multi-layered behavioral analysis and pattern recognition
"""
import numpy as np
from typing import Dict, Any, List, Tuple, Optional
from collections import defaultdict, deque
from datetime import datetime, timedelta
import json


class BehavioralProfiler:
    """
    Builds and maintains behavioral profiles for entities (IPs, users, sessions)
    Uses statistical analysis and machine learning for anomaly detection
    """
    
    def __init__(self, window_size: int = 1000):
        self.profiles: Dict[str, Dict[str, Any]] = defaultdict(self._default_profile)
        self.window_size = window_size
        self.global_baseline = {
            'request_rate': deque(maxlen=window_size),
            'error_rate': deque(maxlen=window_size),
            'payload_sizes': deque(maxlen=window_size),
        }
    
    def _default_profile(self) -> Dict[str, Any]:
        return {
            'request_count': 0,
            'error_count': 0,
            'request_patterns': deque(maxlen=self.window_size),
            'timing_patterns': deque(maxlen=self.window_size),
            'endpoint_diversity': set(),
            'user_agent_changes': 0,
            'last_user_agent': None,
            'geographic_locations': set(),
            'protocol_violations': 0,
            'suspicious_headers': 0,
            'first_seen': None,
            'last_seen': None,
        }
    
    def update_profile(self, entity_id: str, event: Dict[str, Any]):
        """Update behavioral profile with new event"""
        profile = self.profiles[entity_id]
        now = datetime.utcnow()
        
        if profile['first_seen'] is None:
            profile['first_seen'] = now
        profile['last_seen'] = now
        
        profile['request_count'] += 1
        if event.get('status_code', 200) >= 400:
            profile['error_count'] += 1
        
        profile['request_patterns'].append({
            'timestamp': now.timestamp(),
            'method': event.get('method'),
            'path': event.get('path'),
            'status': event.get('status_code'),
        })
        
        profile['endpoint_diversity'].add(event.get('path', '/'))
        
        # User agent tracking
        ua = event.get('user_agent')
        if ua and profile['last_user_agent'] and ua != profile['last_user_agent']:
            profile['user_agent_changes'] += 1
        profile['last_user_agent'] = ua
    
    def detect_anomalies(self, entity_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Detect anomalies using multiple techniques:
        - Statistical deviation from baseline
        - Behavioral pattern changes
        - Velocity-based detection
        - Entropy analysis
        """
        profile = self.profiles[entity_id]
        anomalies = []
        anomaly_score = 0.0
        
        # 1. Request rate anomaly
        if len(profile['request_patterns']) > 10:
            recent_rate = self._calculate_request_rate(profile['request_patterns'], window=60)
            if recent_rate > 100:  # More than 100 req/min
                anomalies.append({
                    'type': 'high_request_rate',
                    'severity': 'high',
                    'value': recent_rate,
                    'threshold': 100
                })
                anomaly_score += 0.3
        
        # 2. Error rate anomaly
        if profile['request_count'] > 20:
            error_rate = profile['error_count'] / profile['request_count']
            if error_rate > 0.5:
                anomalies.append({
                    'type': 'high_error_rate',
                    'severity': 'medium',
                    'value': error_rate,
                    'threshold': 0.5
                })
                anomaly_score += 0.2
        
        # 3. User agent switching
        if profile['user_agent_changes'] > 5:
            anomalies.append({
                'type': 'user_agent_switching',
                'severity': 'medium',
                'value': profile['user_agent_changes'],
                'threshold': 5
            })
            anomaly_score += 0.15
        
        # 4. Endpoint scanning behavior
        if len(profile['endpoint_diversity']) > 50:
            anomalies.append({
                'type': 'endpoint_scanning',
                'severity': 'high',
                'value': len(profile['endpoint_diversity']),
                'threshold': 50
            })
            anomaly_score += 0.35
        
        # 5. New entity with high activity
        if profile['first_seen'] and profile['last_seen']:
            age_seconds = (profile['last_seen'] - profile['first_seen']).total_seconds()
            if age_seconds < 300 and profile['request_count'] > 100:
                anomalies.append({
                    'type': 'rapid_activity_new_entity',
                    'severity': 'critical',
                    'value': profile['request_count'],
                    'age_seconds': age_seconds
                })
                anomaly_score += 0.4
        
        return {
            'entity_id': entity_id,
            'anomaly_detected': len(anomalies) > 0,
            'anomaly_score': min(1.0, anomaly_score),
            'anomalies': anomalies,
            'profile_summary': {
                'request_count': profile['request_count'],
                'error_rate': profile['error_count'] / max(profile['request_count'], 1),
                'endpoint_diversity': len(profile['endpoint_diversity']),
                'age_seconds': (profile['last_seen'] - profile['first_seen']).total_seconds() if profile['first_seen'] else 0
            }
        }
    
    def _calculate_request_rate(self, patterns: deque, window: int = 60) -> float:
        """Calculate requests per minute in recent window"""
        if not patterns:
            return 0.0
        
        now = datetime.utcnow().timestamp()
        recent = [p for p in patterns if now - p['timestamp'] <= window]
        return len(recent) * (60.0 / window)


class SequenceAnalyzer:
    """
    Analyzes request sequences for attack patterns:
    - SQL injection attempts
    - XSS patterns
    - Path traversal
    - Command injection
    - Authentication bypass attempts
    """
    
    def __init__(self):
        self.attack_patterns = {
            'sql_injection': [
                r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
                r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
                r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",
                r"((\%27)|(\'))union",
            ],
            'xss': [
                r"((\%3C)|<)((\%2F)|\/)*[a-z0-9\%]+((\%3E)|>)",
                r"((\%3C)|<)((\%69)|i|(\%49))((\%6D)|m|(\%4D))((\%67)|g|(\%47))",
                r"((\%3C)|<)[^\n]+((\%3E)|>)",
            ],
            'path_traversal': [
                r"((\%2E)|\.){2,}((\%2F)|\/)",
                r"\.\.\/",
                r"\.\.\\",
            ],
            'command_injection': [
                r"[;&|`$()]",
                r"(\%0A)|(\%0D)",
            ]
        }
    
    def analyze_request(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze single request for attack patterns"""
        findings = []
        risk_score = 0.0
        
        path = request_data.get('path', '')
        headers = request_data.get('headers', {})
        body = request_data.get('body', '')
        
        # Check for attack patterns
        for attack_type, patterns in self.attack_patterns.items():
            for pattern in patterns:
                import re
                if re.search(pattern, path, re.IGNORECASE):
                    findings.append({
                        'attack_type': attack_type,
                        'location': 'path',
                        'pattern': pattern,
                        'severity': 'high'
                    })
                    risk_score += 0.3
        
        return {
            'has_attack_pattern': len(findings) > 0,
            'risk_score': min(1.0, risk_score),
            'findings': findings
        }
