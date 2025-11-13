import json
import os
import time
from collections import deque, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Deque, Dict, Any
from flask import request, g, Response
from models.ensemble import EnsembleDetector
from models.explain import generate_explanation
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from security.orchestrator import SecurityOrchestrator


class RealtimeFeatureStore:
    def __init__(self, window_sec: int = 60):
        self.window = window_sec
        self.window5 = 300
        self.data: Dict[str, Deque[float]] = defaultdict(deque)  # timestamps per IP
        self.last_ts: Dict[str, float] = {}

    def update(self, ip: str, now: float) -> Dict[str, Any]:
        dq = self.data[ip]
        dq.append(now)
        # purge
        limit = now - self.window
        while dq and dq[0] < limit:
            dq.popleft()
        # compute features
        req_rate = len(dq)
        # avg time between recent requests (60s)
        if len(dq) >= 2:
            diffs = [dq[i] - dq[i-1] for i in range(1, len(dq))]
            avg_dt = sum(diffs)/len(diffs)
        else:
            avg_dt = self.window
        # 5min count using a separate pass
        count5 = sum(1 for t in dq if t >= now - self.window5)
        return {
            'request_rate': float(req_rate),
            'avg_time_between_requests': float(avg_dt),
            'last_1min_request_count': float(req_rate),
            'last_5min_request_count': float(count5),
        }


class DetectionMiddleware:
    def __init__(self, app, artifacts_dir='models/artifacts', rules_path='models/rules.yaml', events_path='logs/events.jsonl', auto_mitigation=False, conf_threshold=0.7):
        self.app = app
        self.store = RealtimeFeatureStore(window_sec=60)
        self.detector = EnsembleDetector(artifacts_dir=artifacts_dir, rules_path=rules_path)
        self.events_path = events_path
        os.makedirs(os.path.dirname(self.events_path), exist_ok=True)
        self.auto_mitigation = auto_mitigation
        self.conf_threshold = conf_threshold
        
        # Initialize advanced security orchestrator
        self.security_orchestrator = SecurityOrchestrator({
            'auto_block_threshold': 0.8,
            'auto_tarpit_threshold': 0.6,
            'enable_auto_response': auto_mitigation
        })

    def _log_event(self, payload: Dict[str, Any]):
        with open(self.events_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(payload) + '\n')

    def before(self):
        g._start_time = time.time()
        
        # Advanced security pre-processing
        ip = request.headers.get('X-Forwarded-For', request.remote_addr or '0.0.0.0').split(',')[0].strip()
        
        # Build request data for security analysis
        request_data = {
            'src_ip': ip,
            'method': request.method,
            'path': request.path,
            'headers': dict(request.headers),
            'user_agent': request.headers.get('User-Agent', '-'),
            'query_params': dict(request.args),
        }
        
        # Run comprehensive security analysis
        security_analysis = self.security_orchestrator.analyze_request(request_data)
        g._security_analysis = security_analysis
        
        # Handle security decisions
        if security_analysis['decision'] == 'block':
            return Response(
                json.dumps({
                    'error': 'Access Denied',
                    'reason': 'Security policy violation',
                    'request_id': str(time.time())
                }),
                status=403,
                mimetype='application/json'
            )
        elif security_analysis['decision'] == 'honeypot':
            # Redirect to honeypot handler
            return self.security_orchestrator.honeypot.handle_honeypot_request(request.path)
        elif security_analysis['decision'] == 'tarpit':
            # Slow down the attacker
            return self.security_orchestrator.tarpit.slow_response()

    def after(self, response):
        try:
            now = time.time()
            start = getattr(g, '_start_time', now)
            duration = max(0.0, now - start)
            ip = request.headers.get('X-Forwarded-For', request.remote_addr or '0.0.0.0').split(',')[0].strip()
            method = request.method
            path = request.path
            status = response.status_code
            headers_count = len(request.headers)
            body_bytes = int(request.content_length or 0)
            # Optional header-driven overrides for demo
            override_req = request.headers.get('X-Simulate-Request-Duration')
            override_conn = request.headers.get('X-Simulate-Connection-Duration')
            override_hdrs = request.headers.get('X-Simulate-Headers-Count')

            ttfb = duration * 0.3  # simple proxy; real TTFB requires streaming hooks
            bytes_tx = max(len(response.get_data(as_text=False) or b''), 0)
            conn_duration = duration  # per-request in this demo
            if override_req:
                try:
                    duration = float(override_req)
                except Exception:
                    pass
            if override_conn:
                try:
                    conn_duration = float(override_conn)
                except Exception:
                    pass
            if override_hdrs:
                try:
                    headers_count = int(override_hdrs)
                except Exception:
                    pass

            roll = self.store.update(ip, now)
            row_features = {
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'src_ip': ip,
                'client_port': 0,
                'method': method,
                'path': path,
                'status_code': status,
                'bytes_transferred': float(bytes_tx),
                'request_duration_sec': float(duration),
                'connection_duration_sec': float(conn_duration),
                'headers_count': float(headers_count),
                'body_bytes': float(body_bytes),
                'time_to_first_byte_sec': float(ttfb),
                'user_agent': request.headers.get('User-Agent', '-')
            }
            features = {
                'request_duration_sec': row_features['request_duration_sec'],
                'connection_duration_sec': row_features['connection_duration_sec'],
                'bytes_transferred': row_features['bytes_transferred'],
                'headers_count': row_features['headers_count'],
                'body_bytes': row_features['body_bytes'],
                'time_to_first_byte_sec': row_features['time_to_first_byte_sec'],
                **roll,
                'header_rate': (row_features['headers_count'] / row_features['connection_duration_sec']) if row_features['connection_duration_sec'] else 0.0,
            }
            decision = self.detector.predict(features)
            explanation = generate_explanation(features, decision)

            event = {
                'timestamp': row_features['timestamp'],
                'src_ip': ip,
                'method': method,
                'path': path,
                'status_code': status,
                'features': features,
                'decision': decision,
                'explanation': explanation,
            }
            self._log_event(event)

            # auto mitigation (dry-run placeholder)
            if self.auto_mitigation and decision['decision'] == 'attack' and decision['confidence'] >= self.conf_threshold:
                from .mitigation import MitigationExecutor
                MitigationExecutor(dry_run=True).block_ip(ip, reason='auto-attack-detected', confidence=decision['confidence'])
        except Exception:
            pass
        return response
