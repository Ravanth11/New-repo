"""
Security Orchestration, Automation and Response (SOAR)
Coordinates all security components and automates response workflows
"""
from typing import Dict, Any, List, Optional
from datetime import datetime
import json

from .threat_intel import ThreatIntelligenceEngine
from .anomaly_detection import BehavioralProfiler, SequenceAnalyzer
from .waf import WebApplicationFirewall
from .honeypot import HoneypotManager, TarpitHandler
from .forensics import ForensicsEngine
from .crypto_engine import CryptoEngine


class SecurityOrchestrator:
    """
    Central security orchestration system that:
    - Coordinates all security components
    - Implements automated response playbooks
    - Manages threat lifecycle
    - Provides unified security API
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        
        # Initialize all security components
        self.threat_intel = ThreatIntelligenceEngine()
        self.behavioral_profiler = BehavioralProfiler()
        self.sequence_analyzer = SequenceAnalyzer()
        self.waf = WebApplicationFirewall()
        self.honeypot = HoneypotManager()
        self.tarpit = TarpitHandler()
        self.forensics = ForensicsEngine()
        self.crypto = CryptoEngine()
        
        # Response automation settings
        self.auto_block_threshold = self.config.get('auto_block_threshold', 0.8)
        self.auto_tarpit_threshold = self.config.get('auto_tarpit_threshold', 0.6)
        self.enable_auto_response = self.config.get('enable_auto_response', True)
    
    def analyze_request(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Comprehensive request analysis through all security layers
        Returns unified security assessment
        """
        ip = request_data.get('src_ip', '0.0.0.0')
        path = request_data.get('path', '/')
        
        analysis = {
            'timestamp': datetime.utcnow().isoformat(),
            'request': request_data,
            'threat_level': 0.0,
            'decision': 'allow',
            'reasons': [],
            'actions_taken': [],
        }
        
        # Layer 1: Honeypot detection
        if self.honeypot.is_honeypot_endpoint(path):
            analysis['threat_level'] = 1.0
            analysis['decision'] = 'honeypot'
            analysis['reasons'].append('Honeypot endpoint accessed')
            
            # Create incident
            incident_id = self.forensics.create_incident(
                'honeypot_interaction',
                'high',
                f'IP {ip} accessed honeypot endpoint {path}'
            )
            self.forensics.add_evidence(incident_id, 'http_request', request_data)
            
            return analysis
        
        # Layer 2: WAF inspection
        waf_allowed, waf_violation = self.waf.inspect_request()
        if not waf_allowed:
            analysis['threat_level'] = 0.9
            analysis['decision'] = 'block'
            analysis['reasons'].append(f"WAF violation: {waf_violation.get('rule_name')}")
            analysis['waf_violation'] = waf_violation
            
            # Create incident for critical violations
            if waf_violation.get('severity') == 'critical':
                incident_id = self.forensics.create_incident(
                    'waf_violation',
                    'critical',
                    f"Critical WAF violation from {ip}"
                )
                self.forensics.add_evidence(incident_id, 'waf_violation', waf_violation)
            
            return analysis
        
        # Layer 3: Threat intelligence
        threat_intel = self.threat_intel.check_ip_reputation(ip)
        if threat_intel['is_known_malicious']:
            analysis['threat_level'] = max(analysis['threat_level'], 0.95)
            analysis['decision'] = 'block'
            analysis['reasons'].append('Known malicious IP')
        elif threat_intel['risk_score'] > 7.0:
            analysis['threat_level'] = max(analysis['threat_level'], 0.7)
            analysis['reasons'].append(f"High risk IP (score: {threat_intel['risk_score']})")
        
        analysis['threat_intel'] = threat_intel
        
        # Layer 4: Behavioral analysis
        self.behavioral_profiler.update_profile(ip, request_data)
        behavioral_anomalies = self.behavioral_profiler.detect_anomalies(ip, request_data)
        
        if behavioral_anomalies['anomaly_detected']:
            analysis['threat_level'] = max(
                analysis['threat_level'],
                behavioral_anomalies['anomaly_score']
            )
            analysis['reasons'].append(
                f"Behavioral anomalies detected: {len(behavioral_anomalies['anomalies'])}"
            )
            analysis['behavioral_anomalies'] = behavioral_anomalies
        
        # Layer 5: Attack pattern detection
        attack_analysis = self.sequence_analyzer.analyze_request(request_data)
        if attack_analysis['has_attack_pattern']:
            analysis['threat_level'] = max(analysis['threat_level'], 0.85)
            analysis['reasons'].append('Attack patterns detected')
            analysis['attack_patterns'] = attack_analysis
        
        # Determine final decision
        if analysis['threat_level'] >= self.auto_block_threshold:
            analysis['decision'] = 'block'
        elif analysis['threat_level'] >= self.auto_tarpit_threshold:
            analysis['decision'] = 'tarpit'
        else:
            analysis['decision'] = 'allow'
        
        # Execute automated response
        if self.enable_auto_response:
            self._execute_response(analysis, ip)
        
        return analysis
    
    def _execute_response(self, analysis: Dict[str, Any], ip: str):
        """Execute automated response based on threat level"""
        decision = analysis['decision']
        
        if decision == 'block':
            self.waf.block_ip(ip)
            analysis['actions_taken'].append(f'Blocked IP {ip}')
            
            # Create incident
            incident_id = self.forensics.create_incident(
                'automated_block',
                'high',
                f'Automatically blocked IP {ip} due to threat level {analysis["threat_level"]}'
            )
            self.forensics.add_evidence(incident_id, 'security_analysis', analysis)
        
        elif decision == 'tarpit':
            analysis['actions_taken'].append(f'Tarpitting IP {ip}')
    
    def get_security_posture(self) -> Dict[str, Any]:
        """Get overall security posture and statistics"""
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'waf_stats': self.waf.get_statistics(),
            'active_incidents': len(self.forensics.active_incidents),
            'blocked_ips': len(self.waf.blocked_ips),
            'honeypot_interactions': len(self.honeypot.trapped_ips),
            'behavioral_profiles': len(self.behavioral_profiler.profiles),
        }
    
    def generate_security_report(self, time_range: str = '24h') -> Dict[str, Any]:
        """Generate comprehensive security report"""
        return {
            'generated_at': datetime.utcnow().isoformat(),
            'time_range': time_range,
            'security_posture': self.get_security_posture(),
            'top_threats': self._get_top_threats(),
            'incident_summary': self._get_incident_summary(),
            'recommendations': self._get_security_recommendations(),
        }
    
    def _get_top_threats(self) -> List[Dict[str, Any]]:
        """Get top threats by severity"""
        threats = []
        
        # Get IPs with highest threat scores
        for ip, data in self.honeypot.trapped_ips.items():
            threats.append({
                'ip': ip,
                'threat_score': data['threat_score'],
                'type': 'honeypot_interaction'
            })
        
        threats.sort(key=lambda x: x['threat_score'], reverse=True)
        return threats[:10]
    
    def _get_incident_summary(self) -> Dict[str, Any]:
        """Get summary of security incidents"""
        incidents = self.forensics.active_incidents
        
        return {
            'total': len(incidents),
            'by_severity': {
                'critical': sum(1 for i in incidents.values() if i['severity'] == 'critical'),
                'high': sum(1 for i in incidents.values() if i['severity'] == 'high'),
                'medium': sum(1 for i in incidents.values() if i['severity'] == 'medium'),
                'low': sum(1 for i in incidents.values() if i['severity'] == 'low'),
            },
            'by_status': {
                'open': sum(1 for i in incidents.values() if i['status'] == 'open'),
                'closed': sum(1 for i in incidents.values() if i['status'] == 'closed'),
            }
        }
    
    def _get_security_recommendations(self) -> List[str]:
        """Generate security recommendations"""
        recommendations = []
        
        stats = self.get_security_posture()
        
        if stats['blocked_ips'] > 100:
            recommendations.append("High number of blocked IPs detected. Consider implementing geo-blocking.")
        
        if stats['honeypot_interactions'] > 50:
            recommendations.append("Significant honeypot activity. Review and update threat intelligence feeds.")
        
        if stats['active_incidents'] > 10:
            recommendations.append("Multiple active incidents. Consider increasing security team capacity.")
        
        return recommendations
