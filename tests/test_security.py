"""
Comprehensive security component tests
"""
import pytest
import os
import json
from datetime import datetime

# Security component imports
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security.waf import WebApplicationFirewall, WAFRule
from security.threat_intel import ThreatIntelligenceEngine, ThreatIndicator
from security.anomaly_detection import BehavioralProfiler, SequenceAnalyzer
from security.honeypot import HoneypotManager
from security.forensics import ForensicsEngine
from security.crypto_engine import CryptoEngine
from security.orchestrator import SecurityOrchestrator


class TestWAF:
    """Test Web Application Firewall"""
    
    def test_waf_initialization(self):
        waf = WebApplicationFirewall()
        assert len(waf.rules) > 0
        assert len(waf.blocked_ips) == 0
    
    def test_sql_injection_detection(self):
        waf = WebApplicationFirewall()
        # Simulate request with SQL injection
        from flask import Flask
        app = Flask(__name__)
        
        with app.test_request_context('/?id=1 UNION SELECT * FROM users'):
            allowed, violation = waf.inspect_request()
            assert not allowed
            assert violation['rule_id'].startswith('SQL')
    
    def test_xss_detection(self):
        waf = WebApplicationFirewall()
        from flask import Flask
        app = Flask(__name__)
        
        with app.test_request_context('/?input=<script>alert(1)</script>'):
            allowed, violation = waf.inspect_request()
            assert not allowed
            assert violation['rule_id'].startswith('XSS')
    
    def test_ip_blocking(self):
        waf = WebApplicationFirewall()
        test_ip = '192.168.1.100'
        
        waf.block_ip(test_ip)
        assert test_ip in waf.blocked_ips
        
        waf.unblock_ip(test_ip)
        assert test_ip not in waf.blocked_ips
    
    def test_rate_limiting(self):
        waf = WebApplicationFirewall()
        test_ip = '192.168.1.101'
        
        # Simulate 100 requests (should pass)
        for _ in range(100):
            assert waf._check_rate_limit(test_ip, max_requests=100)
        
        # 101st request should fail
        assert not waf._check_rate_limit(test_ip, max_requests=100)


class TestThreatIntel:
    """Test Threat Intelligence Engine"""
    
    def test_threat_intel_initialization(self):
        ti = ThreatIntelligenceEngine()
        assert ti.cache_dir is not None
        assert isinstance(ti.known_malicious, set)
    
    def test_ip_reputation_check(self):
        ti = ThreatIntelligenceEngine()
        reputation = ti.check_ip_reputation('8.8.8.8')
        
        assert 'risk_score' in reputation
        assert 'is_known_malicious' in reputation
        assert 'geolocation' in reputation
        assert 0 <= reputation['risk_score'] <= 10
    
    def test_add_threat_indicator(self):
        ti = ThreatIntelligenceEngine()
        
        indicator = ThreatIndicator(
            indicator='192.168.1.200',
            indicator_type='ip',
            threat_level=9,
            categories=['malware', 'botnet'],
            first_seen=datetime.utcnow().isoformat(),
            last_seen=datetime.utcnow().isoformat(),
            source='test',
            confidence=0.95,
            metadata={}
        )
        
        ti.add_threat_indicator(indicator)
        assert '192.168.1.200' in ti.known_malicious


class TestBehavioralAnalysis:
    """Test Behavioral Analysis"""
    
    def test_behavioral_profiler_initialization(self):
        profiler = BehavioralProfiler()
        assert len(profiler.profiles) == 0
    
    def test_profile_update(self):
        profiler = BehavioralProfiler()
        entity_id = 'test_ip_1'
        
        event = {
            'method': 'GET',
            'path': '/api/users',
            'status_code': 200,
            'user_agent': 'Mozilla/5.0'
        }
        
        profiler.update_profile(entity_id, event)
        
        assert entity_id in profiler.profiles
        assert profiler.profiles[entity_id]['request_count'] == 1
    
    def test_anomaly_detection_high_rate(self):
        profiler = BehavioralProfiler()
        entity_id = 'test_ip_2'
        
        # Simulate high request rate
        for i in range(150):
            event = {
                'method': 'GET',
                'path': f'/api/endpoint{i}',
                'status_code': 200,
                'user_agent': 'Bot'
            }
            profiler.update_profile(entity_id, event)
        
        result = profiler.detect_anomalies(entity_id, event)
        
        assert result['anomaly_detected']
        assert result['anomaly_score'] > 0
    
    def test_sequence_analyzer(self):
        analyzer = SequenceAnalyzer()
        
        # Test SQL injection detection
        request_data = {
            'path': '/api/users?id=1 UNION SELECT',
            'headers': {},
            'body': ''
        }
        
        result = analyzer.analyze_request(request_data)
        assert result['has_attack_pattern']
        assert result['risk_score'] > 0


class TestHoneypot:
    """Test Honeypot System"""
    
    def test_honeypot_initialization(self):
        honeypot = HoneypotManager()
        assert len(honeypot.honeypot_endpoints) > 0
    
    def test_honeypot_endpoint_detection(self):
        honeypot = HoneypotManager()
        
        assert honeypot.is_honeypot_endpoint('/admin')
        assert honeypot.is_honeypot_endpoint('/.env')
        assert not honeypot.is_honeypot_endpoint('/api/users')
    
    def test_ip_trapping(self):
        honeypot = HoneypotManager()
        test_ip = '192.168.1.150'
        
        honeypot._mark_ip_suspicious(test_ip, '/admin')
        
        assert honeypot.is_ip_trapped(test_ip)
        assert honeypot.get_ip_threat_score(test_ip) > 0


class TestForensics:
    """Test Digital Forensics"""
    
    def test_forensics_initialization(self):
        forensics = ForensicsEngine()
        assert os.path.exists(forensics.evidence_dir)
    
    def test_incident_creation(self):
        forensics = ForensicsEngine()
        
        incident_id = forensics.create_incident(
            'test_incident',
            'high',
            'Test incident for unit testing'
        )
        
        assert incident_id.startswith('INC-')
        assert incident_id in forensics.active_incidents
    
    def test_evidence_collection(self):
        forensics = ForensicsEngine()
        
        incident_id = forensics.create_incident(
            'test_incident',
            'medium',
            'Test incident'
        )
        
        evidence_data = {
            'ip': '192.168.1.100',
            'action': 'suspicious_request',
            'details': 'Test evidence'
        }
        
        forensics.add_evidence(incident_id, 'test_evidence', evidence_data)
        
        incident = forensics.active_incidents[incident_id]
        assert len(incident['events']) > 0
    
    def test_incident_closure(self):
        forensics = ForensicsEngine()
        
        incident_id = forensics.create_incident(
            'test_incident',
            'low',
            'Test incident'
        )
        
        forensics.close_incident(incident_id, 'Resolved - false positive')
        
        assert forensics.active_incidents[incident_id]['status'] == 'closed'


class TestCryptoEngine:
    """Test Cryptographic Engine"""
    
    def test_crypto_initialization(self):
        crypto = CryptoEngine()
        assert crypto.private_key is not None
        assert crypto.public_key is not None
        assert crypto.master_key is not None
    
    def test_aes_encryption_decryption(self):
        crypto = CryptoEngine()
        plaintext = b"Sensitive data to encrypt"
        
        encrypted = crypto.encrypt_aes_gcm(plaintext)
        assert 'ciphertext' in encrypted
        assert 'nonce' in encrypted
        assert 'tag' in encrypted
        
        decrypted = crypto.decrypt_aes_gcm(encrypted)
        assert decrypted == plaintext
    
    def test_rsa_signing_verification(self):
        crypto = CryptoEngine()
        data = b"Data to sign"
        
        signature = crypto.sign_data(data)
        assert crypto.verify_signature(data, signature)
        
        # Test with tampered data
        tampered_data = b"Tampered data"
        assert not crypto.verify_signature(tampered_data, signature)
    
    def test_jwt_generation_verification(self):
        crypto = CryptoEngine()
        payload = {'user_id': '123', 'role': 'admin'}
        
        token = crypto.generate_jwt(payload, expiry_hours=1)
        assert token is not None
        
        decoded = crypto.verify_jwt(token)
        assert decoded is not None
        assert decoded['user_id'] == '123'
    
    def test_hmac_signing(self):
        crypto = CryptoEngine()
        message = "Message to sign"
        
        signature = crypto.hmac_sign(message)
        assert signature is not None
        assert len(signature) > 0
    
    def test_secure_hash(self):
        crypto = CryptoEngine()
        data = "Data to hash"
        
        hash1 = crypto.secure_hash(data)
        hash2 = crypto.secure_hash(data)
        
        assert hash1 == hash2  # Same input = same hash
        assert len(hash1) == 64  # SHA-256 produces 64 hex characters


class TestSecurityOrchestrator:
    """Test Security Orchestrator"""
    
    def test_orchestrator_initialization(self):
        orchestrator = SecurityOrchestrator()
        
        assert orchestrator.waf is not None
        assert orchestrator.threat_intel is not None
        assert orchestrator.behavioral_profiler is not None
        assert orchestrator.honeypot is not None
        assert orchestrator.forensics is not None
    
    def test_request_analysis(self):
        orchestrator = SecurityOrchestrator({
            'enable_auto_response': False
        })
        
        request_data = {
            'src_ip': '192.168.1.100',
            'method': 'GET',
            'path': '/api/users',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'user_agent': 'Mozilla/5.0',
            'query_params': {}
        }
        
        analysis = orchestrator.analyze_request(request_data)
        
        assert 'threat_level' in analysis
        assert 'decision' in analysis
        assert 'reasons' in analysis
        assert analysis['decision'] in ['allow', 'block', 'tarpit', 'honeypot']
    
    def test_honeypot_detection(self):
        orchestrator = SecurityOrchestrator({
            'enable_auto_response': False
        })
        
        request_data = {
            'src_ip': '192.168.1.101',
            'method': 'GET',
            'path': '/admin',
            'headers': {},
            'user_agent': 'Bot',
            'query_params': {}
        }
        
        analysis = orchestrator.analyze_request(request_data)
        
        assert analysis['decision'] == 'honeypot'
        assert analysis['threat_level'] == 1.0
    
    def test_security_posture(self):
        orchestrator = SecurityOrchestrator()
        
        posture = orchestrator.get_security_posture()
        
        assert 'waf_stats' in posture
        assert 'active_incidents' in posture
        assert 'blocked_ips' in posture


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
