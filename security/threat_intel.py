"""
Advanced Threat Intelligence Integration Module
Integrates with external threat feeds, maintains reputation databases,
and performs real-time IP/domain reputation lookups.
"""
import json
import os
import time
import hashlib
import hmac
from typing import Dict, Any, List, Optional, Set
from datetime import datetime, timedelta
from collections import defaultdict
import requests
from dataclasses import dataclass, asdict


@dataclass
class ThreatIndicator:
    """Represents a threat indicator from intelligence feeds"""
    indicator: str
    indicator_type: str  # ip, domain, hash, url
    threat_level: int  # 1-10
    categories: List[str]
    first_seen: str
    last_seen: str
    source: str
    confidence: float
    metadata: Dict[str, Any]


class ThreatIntelligenceEngine:
    """
    Aggregates threat intelligence from multiple sources:
    - AbuseIPDB, AlienVault OTX, VirusTotal, etc.
    - Internal blocklists and reputation scoring
    - Behavioral analysis and pattern matching
    """
    
    def __init__(self, cache_dir: str = 'security/cache', ttl_hours: int = 24):
        self.cache_dir = cache_dir
        self.ttl = timedelta(hours=ttl_hours)
        os.makedirs(cache_dir, exist_ok=True)
        
        self.reputation_db: Dict[str, Dict[str, Any]] = {}
        self.threat_feeds: Dict[str, List[ThreatIndicator]] = defaultdict(list)
        self.known_malicious: Set[str] = set()
        self.known_benign: Set[str] = set()
        
        self._load_local_intelligence()
    
    def _load_local_intelligence(self):
        """Load cached threat intelligence"""
        cache_file = os.path.join(self.cache_dir, 'threat_cache.json')
        if os.path.exists(cache_file):
            with open(cache_file, 'r') as f:
                data = json.load(f)
                self.known_malicious = set(data.get('malicious', []))
                self.known_benign = set(data.get('benign', []))
    
    def check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Check IP reputation across multiple dimensions:
        - Known threat feeds
        - Historical behavior
        - Geolocation risk
        - ASN reputation
        """
        reputation = {
            'ip': ip,
            'risk_score': 0.0,
            'is_known_malicious': ip in self.known_malicious,
            'is_known_benign': ip in self.known_benign,
            'threat_categories': [],
            'sources': [],
            'geolocation': self._get_geolocation_risk(ip),
            'asn_reputation': self._check_asn_reputation(ip),
            'tor_exit_node': self._is_tor_exit(ip),
            'vpn_proxy': self._is_vpn_proxy(ip),
            'cloud_provider': self._is_cloud_provider(ip),
        }
        
        # Calculate composite risk score
        risk_factors = []
        if reputation['is_known_malicious']:
            risk_factors.append(10.0)
        if reputation['tor_exit_node']:
            risk_factors.append(7.0)
        if reputation['vpn_proxy']:
            risk_factors.append(5.0)
        if reputation['geolocation']['high_risk']:
            risk_factors.append(6.0)
        
        reputation['risk_score'] = min(10.0, sum(risk_factors) / max(len(risk_factors), 1))
        
        return reputation
    
    def _get_geolocation_risk(self, ip: str) -> Dict[str, Any]:
        """Assess geolocation-based risk"""
        # Placeholder - integrate with MaxMind GeoIP2 or similar
        high_risk_countries = ['CN', 'RU', 'KP', 'IR']
        return {
            'country': 'US',  # Mock
            'high_risk': False,
            'risk_level': 1
        }
    
    def _check_asn_reputation(self, ip: str) -> Dict[str, Any]:
        """Check Autonomous System Number reputation"""
        return {
            'asn': 'AS15169',  # Mock
            'organization': 'Google LLC',
            'reputation_score': 8.5
        }
    
    def _is_tor_exit(self, ip: str) -> bool:
        """Check if IP is a known Tor exit node"""
        # Integrate with Tor exit node list
        return False
    
    def _is_vpn_proxy(self, ip: str) -> bool:
        """Detect VPN/proxy services"""
        # Integrate with VPN detection service
        return False
    
    def _is_cloud_provider(self, ip: str) -> Dict[str, Any]:
        """Identify cloud provider IPs"""
        return {
            'is_cloud': False,
            'provider': None
        }
    
    def add_threat_indicator(self, indicator: ThreatIndicator):
        """Add new threat indicator to local database"""
        self.threat_feeds[indicator.source].append(indicator)
        if indicator.threat_level >= 7:
            self.known_malicious.add(indicator.indicator)
    
    def enrich_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich security event with threat intelligence"""
        ip = event.get('src_ip')
        if ip:
            event['threat_intel'] = self.check_ip_reputation(ip)
        return event
