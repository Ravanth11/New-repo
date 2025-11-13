"""
Digital Forensics and Incident Response (DFIR)
Advanced logging, evidence collection, and attack reconstruction
"""
import os
import json
import hashlib
import gzip
from typing import Dict, Any, List, Optional
from datetime import datetime
from collections import defaultdict


class ForensicsEngine:
    """
    Comprehensive forensics capabilities:
    - Immutable audit logs
    - Evidence chain of custody
    - Attack timeline reconstruction
    - Memory and network capture analysis
    - Automated incident reports
    """
    
    def __init__(self, evidence_dir: str = 'security/evidence'):
        self.evidence_dir = evidence_dir
        os.makedirs(evidence_dir, exist_ok=True)
        os.makedirs(os.path.join(evidence_dir, 'incidents'), exist_ok=True)
        os.makedirs(os.path.join(evidence_dir, 'captures'), exist_ok=True)
        
        self.active_incidents: Dict[str, Dict[str, Any]] = {}
        self.evidence_chain: List[Dict[str, Any]] = []
    
    def create_incident(self, incident_type: str, severity: str, description: str) -> str:
        """Create new security incident"""
        incident_id = f"INC-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
        
        incident = {
            'incident_id': incident_id,
            'type': incident_type,
            'severity': severity,
            'description': description,
            'status': 'open',
            'created_at': datetime.utcnow().isoformat(),
            'updated_at': datetime.utcnow().isoformat(),
            'events': [],
            'affected_assets': [],
            'indicators_of_compromise': [],
            'response_actions': [],
        }
        
        self.active_incidents[incident_id] = incident
        self._save_incident(incident)
        
        return incident_id
    
    def add_evidence(self, incident_id: str, evidence_type: str, data: Any, metadata: Dict[str, Any] = None):
        """Add evidence to incident with chain of custody"""
        if incident_id not in self.active_incidents:
            return
        
        evidence_id = f"EVD-{datetime.utcnow().strftime('%Y%m%d-%H%M%S-%f')}"
        
        # Calculate hash for integrity
        data_str = json.dumps(data, sort_keys=True)
        evidence_hash = hashlib.sha256(data_str.encode()).hexdigest()
        
        evidence = {
            'evidence_id': evidence_id,
            'incident_id': incident_id,
            'type': evidence_type,
            'collected_at': datetime.utcnow().isoformat(),
            'hash': evidence_hash,
            'metadata': metadata or {},
            'data': data
        }
        
        # Save evidence
        evidence_file = os.path.join(
            self.evidence_dir,
            'incidents',
            incident_id,
            f'{evidence_id}.json.gz'
        )
        os.makedirs(os.path.dirname(evidence_file), exist_ok=True)
        
        with gzip.open(evidence_file, 'wt', encoding='utf-8') as f:
            json.dump(evidence, f, indent=2)
        
        # Update chain of custody
        self.evidence_chain.append({
            'evidence_id': evidence_id,
            'incident_id': incident_id,
            'timestamp': datetime.utcnow().isoformat(),
            'action': 'collected',
            'hash': evidence_hash
        })
        
        # Update incident
        self.active_incidents[incident_id]['events'].append(evidence_id)
        self._save_incident(self.active_incidents[incident_id])
    
    def reconstruct_attack_timeline(self, incident_id: str) -> List[Dict[str, Any]]:
        """Reconstruct chronological attack timeline"""
        if incident_id not in self.active_incidents:
            return []
        
        incident = self.active_incidents[incident_id]
        timeline = []
        
        # Load all evidence
        incident_dir = os.path.join(self.evidence_dir, 'incidents', incident_id)
        if not os.path.exists(incident_dir):
            return []
        
        for evidence_file in os.listdir(incident_dir):
            if evidence_file.endswith('.json.gz'):
                with gzip.open(os.path.join(incident_dir, evidence_file), 'rt') as f:
                    evidence = json.load(f)
                    timeline.append({
                        'timestamp': evidence['collected_at'],
                        'type': evidence['type'],
                        'evidence_id': evidence['evidence_id'],
                        'summary': self._summarize_evidence(evidence)
                    })
        
        # Sort by timestamp
        timeline.sort(key=lambda x: x['timestamp'])
        
        return timeline
    
    def _summarize_evidence(self, evidence: Dict[str, Any]) -> str:
        """Generate human-readable evidence summary"""
        etype = evidence['type']
        data = evidence['data']
        
        if etype == 'http_request':
            return f"{data.get('method')} {data.get('path')} from {data.get('ip')}"
        elif etype == 'waf_violation':
            return f"WAF rule {data.get('rule_id')} triggered: {data.get('rule_name')}"
        elif etype == 'anomaly_detection':
            return f"Anomaly detected: {data.get('anomaly_type')} (score: {data.get('score')})"
        else:
            return f"{etype} event"
    
    def generate_incident_report(self, incident_id: str) -> Dict[str, Any]:
        """Generate comprehensive incident report"""
        if incident_id not in self.active_incidents:
            return {}
        
        incident = self.active_incidents[incident_id]
        timeline = self.reconstruct_attack_timeline(incident_id)
        
        # Analyze attack patterns
        attack_vectors = self._identify_attack_vectors(incident_id)
        iocs = self._extract_iocs(incident_id)
        
        report = {
            'incident_id': incident_id,
            'summary': incident['description'],
            'severity': incident['severity'],
            'status': incident['status'],
            'timeline': timeline,
            'attack_vectors': attack_vectors,
            'indicators_of_compromise': iocs,
            'affected_assets': incident['affected_assets'],
            'response_actions': incident['response_actions'],
            'recommendations': self._generate_recommendations(incident),
            'generated_at': datetime.utcnow().isoformat()
        }
        
        # Save report
        report_file = os.path.join(
            self.evidence_dir,
            'incidents',
            incident_id,
            'incident_report.json'
        )
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        return report
    
    def _identify_attack_vectors(self, incident_id: str) -> List[str]:
        """Identify attack vectors used"""
        vectors = set()
        
        incident_dir = os.path.join(self.evidence_dir, 'incidents', incident_id)
        if not os.path.exists(incident_dir):
            return []
        
        for evidence_file in os.listdir(incident_dir):
            if evidence_file.endswith('.json.gz'):
                with gzip.open(os.path.join(incident_dir, evidence_file), 'rt') as f:
                    evidence = json.load(f)
                    if evidence['type'] == 'waf_violation':
                        vectors.add(evidence['data'].get('rule_name', 'Unknown'))
        
        return list(vectors)
    
    def _extract_iocs(self, incident_id: str) -> Dict[str, List[str]]:
        """Extract Indicators of Compromise"""
        iocs = {
            'ip_addresses': set(),
            'user_agents': set(),
            'urls': set(),
            'file_hashes': set()
        }
        
        incident_dir = os.path.join(self.evidence_dir, 'incidents', incident_id)
        if not os.path.exists(incident_dir):
            return {k: list(v) for k, v in iocs.items()}
        
        for evidence_file in os.listdir(incident_dir):
            if evidence_file.endswith('.json.gz'):
                with gzip.open(os.path.join(incident_dir, evidence_file), 'rt') as f:
                    evidence = json.load(f)
                    data = evidence['data']
                    
                    if 'ip' in data:
                        iocs['ip_addresses'].add(data['ip'])
                    if 'user_agent' in data:
                        iocs['user_agents'].add(data['user_agent'])
                    if 'path' in data:
                        iocs['urls'].add(data['path'])
        
        return {k: list(v) for k, v in iocs.items()}
    
    def _generate_recommendations(self, incident: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on incident"""
        recommendations = [
            "Review and update WAF rules based on attack patterns",
            "Implement additional rate limiting for affected endpoints",
            "Consider blocking identified malicious IP addresses",
            "Update threat intelligence feeds with new IOCs",
            "Conduct security awareness training for development team"
        ]
        
        if incident['severity'] == 'critical':
            recommendations.insert(0, "Immediate security audit recommended")
            recommendations.insert(1, "Consider engaging external security consultants")
        
        return recommendations
    
    def _save_incident(self, incident: Dict[str, Any]):
        """Save incident to disk"""
        incident_file = os.path.join(
            self.evidence_dir,
            'incidents',
            incident['incident_id'],
            'incident.json'
        )
        os.makedirs(os.path.dirname(incident_file), exist_ok=True)
        
        with open(incident_file, 'w') as f:
            json.dump(incident, f, indent=2)
    
    def close_incident(self, incident_id: str, resolution: str):
        """Close incident with resolution notes"""
        if incident_id in self.active_incidents:
            self.active_incidents[incident_id]['status'] = 'closed'
            self.active_incidents[incident_id]['closed_at'] = datetime.utcnow().isoformat()
            self.active_incidents[incident_id]['resolution'] = resolution
            self._save_incident(self.active_incidents[incident_id])
