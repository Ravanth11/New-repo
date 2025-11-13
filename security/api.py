"""
Security API
RESTful API for security management and monitoring
"""
from flask import Blueprint, request, jsonify, Response
from typing import Dict, Any
import json
from .orchestrator import SecurityOrchestrator
from .crypto_engine import CryptoEngine


security_bp = Blueprint('security', __name__, url_prefix='/api/security')
orchestrator = SecurityOrchestrator()
crypto = CryptoEngine()


@security_bp.route('/health', methods=['GET'])
def health_check():
    """Security system health check"""
    return jsonify({
        'status': 'healthy',
        'components': {
            'waf': 'operational',
            'threat_intel': 'operational',
            'behavioral_analysis': 'operational',
            'forensics': 'operational',
            'honeypot': 'operational'
        }
    })


@security_bp.route('/posture', methods=['GET'])
def get_security_posture():
    """Get current security posture"""
    posture = orchestrator.get_security_posture()
    return jsonify(posture)


@security_bp.route('/threats', methods=['GET'])
def get_threats():
    """Get current threats"""
    threats = orchestrator._get_top_threats()
    return jsonify({'threats': threats})


@security_bp.route('/incidents', methods=['GET'])
def list_incidents():
    """List all security incidents"""
    incidents = []
    for incident_id, incident in orchestrator.forensics.active_incidents.items():
        incidents.append({
            'incident_id': incident_id,
            'type': incident['type'],
            'severity': incident['severity'],
            'status': incident['status'],
            'created_at': incident['created_at']
        })
    return jsonify({'incidents': incidents})


@security_bp.route('/incidents/<incident_id>', methods=['GET'])
def get_incident(incident_id: str):
    """Get detailed incident information"""
    if incident_id not in orchestrator.forensics.active_incidents:
        return jsonify({'error': 'Incident not found'}), 404
    
    incident = orchestrator.forensics.active_incidents[incident_id]
    timeline = orchestrator.forensics.reconstruct_attack_timeline(incident_id)
    
    return jsonify({
        'incident': incident,
        'timeline': timeline
    })


@security_bp.route('/incidents/<incident_id>/report', methods=['GET'])
def generate_incident_report(incident_id: str):
    """Generate comprehensive incident report"""
    report = orchestrator.forensics.generate_incident_report(incident_id)
    
    if not report:
        return jsonify({'error': 'Incident not found'}), 404
    
    return jsonify(report)


@security_bp.route('/incidents/<incident_id>/close', methods=['POST'])
def close_incident(incident_id: str):
    """Close an incident"""
    data = request.get_json()
    resolution = data.get('resolution', 'Resolved')
    
    orchestrator.forensics.close_incident(incident_id, resolution)
    
    return jsonify({'status': 'closed', 'incident_id': incident_id})


@security_bp.route('/waf/rules', methods=['GET'])
def list_waf_rules():
    """List all WAF rules"""
    rules = []
    for rule in orchestrator.waf.rules:
        rules.append({
            'rule_id': rule.rule_id,
            'name': rule.name,
            'severity': rule.severity,
            'action': rule.action,
            'enabled': rule.enabled
        })
    return jsonify({'rules': rules})


@security_bp.route('/waf/rules/<rule_id>/toggle', methods=['POST'])
def toggle_waf_rule(rule_id: str):
    """Enable/disable WAF rule"""
    for rule in orchestrator.waf.rules:
        if rule.rule_id == rule_id:
            rule.enabled = not rule.enabled
            return jsonify({
                'rule_id': rule_id,
                'enabled': rule.enabled
            })
    
    return jsonify({'error': 'Rule not found'}), 404


@security_bp.route('/blocklist', methods=['GET'])
def get_blocklist():
    """Get list of blocked IPs"""
    return jsonify({
        'blocked_ips': list(orchestrator.waf.blocked_ips)
    })


@security_bp.route('/blocklist', methods=['POST'])
def add_to_blocklist():
    """Add IP to blocklist"""
    data = request.get_json()
    ip = data.get('ip')
    
    if not ip:
        return jsonify({'error': 'IP address required'}), 400
    
    orchestrator.waf.block_ip(ip)
    
    return jsonify({
        'status': 'blocked',
        'ip': ip
    })


@security_bp.route('/blocklist/<ip>', methods=['DELETE'])
def remove_from_blocklist(ip: str):
    """Remove IP from blocklist"""
    orchestrator.waf.unblock_ip(ip)
    
    return jsonify({
        'status': 'unblocked',
        'ip': ip
    })


@security_bp.route('/threat-intel/<ip>', methods=['GET'])
def check_ip_reputation(ip: str):
    """Check IP reputation"""
    reputation = orchestrator.threat_intel.check_ip_reputation(ip)
    return jsonify(reputation)


@security_bp.route('/behavioral-profile/<entity_id>', methods=['GET'])
def get_behavioral_profile(entity_id: str):
    """Get behavioral profile for entity"""
    if entity_id not in orchestrator.behavioral_profiler.profiles:
        return jsonify({'error': 'Profile not found'}), 404
    
    profile = orchestrator.behavioral_profiler.profiles[entity_id]
    
    return jsonify({
        'entity_id': entity_id,
        'request_count': profile['request_count'],
        'error_count': profile['error_count'],
        'endpoint_diversity': len(profile['endpoint_diversity']),
        'user_agent_changes': profile['user_agent_changes'],
        'first_seen': profile['first_seen'].isoformat() if profile['first_seen'] else None,
        'last_seen': profile['last_seen'].isoformat() if profile['last_seen'] else None,
    })


@security_bp.route('/honeypot/interactions', methods=['GET'])
def get_honeypot_interactions():
    """Get honeypot interactions"""
    interactions = []
    for ip, data in orchestrator.honeypot.trapped_ips.items():
        interactions.append({
            'ip': ip,
            'threat_score': data['threat_score'],
            'first_seen': data['first_seen'],
            'last_seen': data['last_seen'],
            'interaction_count': len(data['interactions'])
        })
    
    return jsonify({'interactions': interactions})


@security_bp.route('/report', methods=['GET'])
def generate_security_report():
    """Generate comprehensive security report"""
    time_range = request.args.get('time_range', '24h')
    report = orchestrator.generate_security_report(time_range)
    return jsonify(report)


@security_bp.route('/encrypt', methods=['POST'])
def encrypt_data():
    """Encrypt data using AES-256-GCM"""
    data = request.get_json()
    plaintext = data.get('plaintext', '')
    
    encrypted = crypto.encrypt_aes_gcm(plaintext.encode())
    
    return jsonify(encrypted)


@security_bp.route('/decrypt', methods=['POST'])
def decrypt_data():
    """Decrypt AES-256-GCM encrypted data"""
    data = request.get_json()
    
    try:
        decrypted = crypto.decrypt_aes_gcm(data)
        return jsonify({
            'plaintext': decrypted.decode()
        })
    except Exception as e:
        return jsonify({'error': 'Decryption failed'}), 400


@security_bp.route('/token/generate', methods=['POST'])
def generate_token():
    """Generate JWT token"""
    data = request.get_json()
    payload = data.get('payload', {})
    expiry_hours = data.get('expiry_hours', 24)
    
    token = crypto.generate_jwt(payload, expiry_hours)
    
    return jsonify({
        'token': token,
        'expires_in_hours': expiry_hours
    })


@security_bp.route('/token/verify', methods=['POST'])
def verify_token():
    """Verify JWT token"""
    data = request.get_json()
    token = data.get('token')
    
    payload = crypto.verify_jwt(token)
    
    if payload:
        return jsonify({
            'valid': True,
            'payload': payload
        })
    else:
        return jsonify({
            'valid': False,
            'error': 'Invalid or expired token'
        }), 401


def register_security_api(app):
    """Register security API blueprint with Flask app"""
    app.register_blueprint(security_bp)
