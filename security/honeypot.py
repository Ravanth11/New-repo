"""
Advanced Honeypot System
Deception technology to detect, analyze, and trap attackers
"""
import os
import json
import time
import random
from typing import Dict, Any, List, Optional
from datetime import datetime
from flask import Response, request


class HoneypotManager:
    """
    Manages multiple honeypot types:
    - Fake endpoints (admin panels, config files)
    - Credential traps
    - Vulnerable-looking services
    - Tarpit responses (slow down attackers)
    """
    
    def __init__(self, log_dir: str = 'logs/honeypot'):
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        
        self.honeypot_endpoints = {
            '/admin': 'admin_panel',
            '/phpmyadmin': 'database_admin',
            '/.env': 'config_file',
            '/.git/config': 'git_config',
            '/wp-admin': 'wordpress_admin',
            '/backup.sql': 'database_backup',
            '/config.php': 'config_file',
            '/.aws/credentials': 'aws_credentials',
            '/api/v1/users': 'user_enumeration',
            '/debug': 'debug_endpoint',
        }
        
        self.trapped_ips: Dict[str, Dict[str, Any]] = {}
    
    def is_honeypot_endpoint(self, path: str) -> bool:
        """Check if requested path is a honeypot"""
        return path in self.honeypot_endpoints
    
    def handle_honeypot_request(self, path: str) -> Response:
        """
        Handle honeypot request with realistic but fake response
        Log all details for threat intelligence
        """
        ip = request.headers.get('X-Forwarded-For', request.remote_addr or '0.0.0.0')
        
        # Log the interaction
        interaction = {
            'timestamp': datetime.utcnow().isoformat(),
            'ip': ip,
            'path': path,
            'method': request.method,
            'headers': dict(request.headers),
            'user_agent': request.headers.get('User-Agent'),
            'honeypot_type': self.honeypot_endpoints.get(path),
            'query_params': dict(request.args),
        }
        
        self._log_interaction(interaction)
        self._mark_ip_suspicious(ip, path)
        
        # Return realistic fake response
        honeypot_type = self.honeypot_endpoints.get(path)
        
        if honeypot_type == 'admin_panel':
            return self._fake_admin_panel()
        elif honeypot_type == 'database_admin':
            return self._fake_phpmyadmin()
        elif honeypot_type == 'config_file':
            return self._fake_config_file()
        elif honeypot_type == 'git_config':
            return self._fake_git_config()
        elif honeypot_type == 'aws_credentials':
            return self._fake_aws_credentials()
        else:
            return self._generic_honeypot_response()
    
    def _fake_admin_panel(self) -> Response:
        """Fake admin login page"""
        html = """
        <!DOCTYPE html>
        <html>
        <head><title>Admin Login</title></head>
        <body>
            <h1>Administrator Login</h1>
            <form method="POST">
                <input type="text" name="username" placeholder="Username">
                <input type="password" name="password" placeholder="Password">
                <button type="submit">Login</button>
            </form>
        </body>
        </html>
        """
        return Response(html, mimetype='text/html', status=200)
    
    def _fake_phpmyadmin(self) -> Response:
        """Fake phpMyAdmin interface"""
        html = """
        <!DOCTYPE html>
        <html>
        <head><title>phpMyAdmin</title></head>
        <body>
            <h1>phpMyAdmin 4.9.5</h1>
            <p>MySQL Database Administration</p>
            <form method="POST">
                <input type="text" name="pma_username" placeholder="Username">
                <input type="password" name="pma_password" placeholder="Password">
                <button type="submit">Go</button>
            </form>
        </body>
        </html>
        """
        return Response(html, mimetype='text/html', status=200)
    
    def _fake_config_file(self) -> Response:
        """Fake configuration file with honeytokens"""
        config = """
        # Application Configuration
        DB_HOST=10.0.1.100
        DB_USER=app_user_honeypot
        DB_PASS=FakeP@ssw0rd123!
        API_KEY=hpot_1234567890abcdef
        SECRET_KEY=fake_secret_key_do_not_use
        DEBUG=true
        """
        return Response(config, mimetype='text/plain', status=200)
    
    def _fake_git_config(self) -> Response:
        """Fake git config"""
        config = """
        [core]
            repositoryformatversion = 0
            filemode = true
        [remote "origin"]
            url = https://github.com/honeypot/fake-repo.git
            fetch = +refs/heads/*:refs/remotes/origin/*
        """
        return Response(config, mimetype='text/plain', status=200)
    
    def _fake_aws_credentials(self) -> Response:
        """Fake AWS credentials (honeytokens)"""
        creds = """
        [default]
        aws_access_key_id = AKIAHONEYPOT12345678
        aws_secret_access_key = FakeSecretKey1234567890abcdefghijklmno
        region = us-east-1
        """
        return Response(creds, mimetype='text/plain', status=200)
    
    def _generic_honeypot_response(self) -> Response:
        """Generic honeypot response"""
        return Response('OK', status=200)
    
    def _log_interaction(self, interaction: Dict[str, Any]):
        """Log honeypot interaction"""
        log_file = os.path.join(self.log_dir, 'interactions.jsonl')
        with open(log_file, 'a') as f:
            f.write(json.dumps(interaction) + '\n')
    
    def _mark_ip_suspicious(self, ip: str, path: str):
        """Mark IP as suspicious after honeypot interaction"""
        if ip not in self.trapped_ips:
            self.trapped_ips[ip] = {
                'first_seen': datetime.utcnow().isoformat(),
                'interactions': [],
                'threat_score': 0
            }
        
        self.trapped_ips[ip]['interactions'].append({
            'timestamp': datetime.utcnow().isoformat(),
            'path': path
        })
        self.trapped_ips[ip]['threat_score'] += 10
        self.trapped_ips[ip]['last_seen'] = datetime.utcnow().isoformat()
    
    def is_ip_trapped(self, ip: str) -> bool:
        """Check if IP has interacted with honeypots"""
        return ip in self.trapped_ips
    
    def get_ip_threat_score(self, ip: str) -> int:
        """Get threat score for IP based on honeypot interactions"""
        return self.trapped_ips.get(ip, {}).get('threat_score', 0)


class TarpitHandler:
    """
    Tarpit implementation to slow down attackers
    Keeps connections open with slow responses
    """
    
    def __init__(self, delay_seconds: float = 30.0):
        self.delay = delay_seconds
    
    def slow_response(self, content: str = 'Processing...') -> Response:
        """Generate slow streaming response"""
        def generate():
            # Send data very slowly
            for char in content:
                yield char
                time.sleep(self.delay / len(content))
        
        return Response(generate(), mimetype='text/plain')
    
    def infinite_response(self) -> Response:
        """Generate infinite response to tie up attacker resources"""
        def generate():
            while True:
                yield ' ' * 1024  # Send 1KB of spaces
                time.sleep(1)
        
        return Response(generate(), mimetype='text/plain')
