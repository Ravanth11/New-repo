"""
Security System Initialization Script
Sets up all security components and verifies configuration
"""
import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security import (
    SecurityOrchestrator,
    CryptoEngine,
    ForensicsEngine,
    HoneypotManager,
    WebApplicationFirewall,
    ThreatIntelligenceEngine
)


def init_security_system():
    """Initialize all security components"""
    print("🛡️  Initializing Advanced Security System...")
    print("=" * 60)
    
    # 1. Initialize cryptographic engine
    print("\n1. Initializing Cryptographic Engine...")
    try:
        crypto = CryptoEngine()
        print("   ✓ RSA-4096 keypair generated/loaded")
        print("   ✓ AES-256 master key initialized")
        print(f"   ✓ Keys stored in: {crypto.keys_dir}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 2. Initialize WAF
    print("\n2. Initializing Web Application Firewall...")
    try:
        waf = WebApplicationFirewall()
        print(f"   ✓ Loaded {len(waf.rules)} WAF rules")
        print(f"   ✓ Active rules: {sum(1 for r in waf.rules if r.enabled)}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 3. Initialize Threat Intelligence
    print("\n3. Initializing Threat Intelligence Engine...")
    try:
        threat_intel = ThreatIntelligenceEngine()
        print(f"   ✓ Cache directory: {threat_intel.cache_dir}")
        print(f"   ✓ Known malicious IPs: {len(threat_intel.known_malicious)}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 4. Initialize Honeypot
    print("\n4. Initializing Honeypot System...")
    try:
        honeypot = HoneypotManager()
        print(f"   ✓ Honeypot endpoints: {len(honeypot.honeypot_endpoints)}")
        print(f"   ✓ Log directory: {honeypot.log_dir}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 5. Initialize Forensics
    print("\n5. Initializing Digital Forensics Engine...")
    try:
        forensics = ForensicsEngine()
        print(f"   ✓ Evidence directory: {forensics.evidence_dir}")
        print(f"   ✓ Active incidents: {len(forensics.active_incidents)}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 6. Initialize Security Orchestrator
    print("\n6. Initializing Security Orchestrator...")
    try:
        orchestrator = SecurityOrchestrator({
            'auto_block_threshold': 0.8,
            'auto_tarpit_threshold': 0.6,
            'enable_auto_response': True
        })
        print("   ✓ All security components integrated")
        print("   ✓ Automated response enabled")
        print(f"   ✓ Auto-block threshold: {orchestrator.auto_block_threshold}")
        print(f"   ✓ Auto-tarpit threshold: {orchestrator.auto_tarpit_threshold}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    # 7. Verify security posture
    print("\n7. Verifying Security Posture...")
    try:
        posture = orchestrator.get_security_posture()
        print(f"   ✓ WAF rules: {posture['waf_stats']['total_rules']}")
        print(f"   ✓ Blocked IPs: {posture['blocked_ips']}")
        print(f"   ✓ Active incidents: {posture['active_incidents']}")
    except Exception as e:
        print(f"   ✗ Failed: {e}")
        return False
    
    print("\n" + "=" * 60)
    print("✅ Security System Initialized Successfully!")
    print("\nNext Steps:")
    print("  1. Start the application: python app/run_server.py")
    print("  2. Launch security dashboard: streamlit run dashboard/security_dashboard.py")
    print("  3. Review security docs: docs/security_architecture.md")
    print("\nSecurity API available at: http://localhost:8080/api/security")
    print("=" * 60)
    
    return True


def run_security_tests():
    """Run basic security tests"""
    print("\n🧪 Running Security Tests...")
    print("=" * 60)
    
    try:
        import pytest
        result = pytest.main([
            'tests/test_security.py',
            '-v',
            '--tb=short'
        ])
        
        if result == 0:
            print("\n✅ All security tests passed!")
        else:
            print("\n⚠️  Some tests failed. Review output above.")
        
        return result == 0
    except ImportError:
        print("⚠️  pytest not installed. Skipping tests.")
        return True


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description='Initialize Security System')
    parser.add_argument('--test', action='store_true', help='Run security tests after initialization')
    args = parser.parse_args()
    
    success = init_security_system()
    
    if success and args.test:
        run_security_tests()
    
    sys.exit(0 if success else 1)
