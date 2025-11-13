"""
Advanced Attack Simulation
Generates various attacks to populate the dashboard
"""
import requests
import time
import random

BASE_URL = "http://127.0.0.1:5000"

print("=" * 70)
print("🔥 ADVANCED ATTACK SIMULATION")
print("=" * 70)
print("\nThis will generate attacks to populate your dashboard...")
print("Watch the dashboard at: http://localhost:8501\n")

# Attack 1: SQL Injection Attempts
print("1️⃣  Launching SQL Injection attacks (10 attempts)...")
sql_payloads = [
    "1' OR '1'='1",
    "1' UNION SELECT NULL--",
    "1' AND 1=1--",
    "admin'--",
    "1' OR 1=1#",
    "' OR 'x'='x",
    "1'; DROP TABLE users--",
    "1' UNION SELECT username, password FROM users--",
    "' OR 1=1 LIMIT 1--",
    "1' AND '1'='1"
]

for i, payload in enumerate(sql_payloads, 1):
    try:
        # Try different endpoints
        requests.get(f"{BASE_URL}/product/1", params={'id': payload}, timeout=2)
        requests.get(f"{BASE_URL}/", params={'search': payload}, timeout=2)
        print(f"   [{i}/10] SQL injection attempt sent")
        time.sleep(0.5)
    except:
        pass

print("   ✅ SQL injection attacks completed\n")
time.sleep(2)

# Attack 2: XSS Attempts
print("2️⃣  Launching XSS attacks (10 attempts)...")
xss_payloads = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "<iframe src=javascript:alert(1)>",
    "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "<select onfocus=alert(1) autofocus>",
    "<textarea onfocus=alert(1) autofocus>",
    "<marquee onstart=alert(1)>"
]

for i, payload in enumerate(xss_payloads, 1):
    try:
        requests.get(f"{BASE_URL}/", params={'q': payload}, timeout=2)
        print(f"   [{i}/10] XSS attempt sent")
        time.sleep(0.5)
    except:
        pass

print("   ✅ XSS attacks completed\n")
time.sleep(2)

# Attack 3: Path Traversal
print("3️⃣  Launching Path Traversal attacks (5 attempts)...")
path_payloads = [
    "../../../etc/passwd",
    "..\\..\\..\\windows\\system32\\config\\sam",
    "....//....//....//etc/passwd",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "../../../../../../etc/shadow"
]

for i, payload in enumerate(path_payloads, 1):
    try:
        requests.get(f"{BASE_URL}/product/{payload}", timeout=2)
        print(f"   [{i}/5] Path traversal attempt sent")
        time.sleep(0.5)
    except:
        pass

print("   ✅ Path traversal attacks completed\n")
time.sleep(2)

# Attack 4: Endpoint Scanning
print("4️⃣  Launching Endpoint Scanning (50 endpoints)...")
endpoints = [
    '/admin', '/administrator', '/wp-admin', '/phpmyadmin',
    '/backup', '/backups', '/.git', '/.env', '/config',
    '/database', '/db', '/sql', '/mysql', '/postgres',
    '/.aws', '/.ssh', '/keys', '/secret', '/private',
    '/api/users', '/api/admin', '/api/config', '/api/keys',
    '/test', '/debug', '/dev', '/staging', '/prod',
    '/upload', '/uploads', '/files', '/documents',
    '/login', '/signin', '/auth', '/oauth',
    '/dashboard', '/panel', '/control', '/manage',
    '/settings', '/preferences', '/profile', '/account',
    '/robots.txt', '/sitemap.xml', '/.htaccess', '/web.config',
    '/server-status', '/server-info', '/phpinfo.php',
    '/readme.md', '/changelog.txt', '/version.txt'
]

for i, endpoint in enumerate(endpoints, 1):
    try:
        requests.get(f"{BASE_URL}{endpoint}", timeout=1)
        if i % 10 == 0:
            print(f"   [{i}/50] Scanning endpoints...")
        time.sleep(0.2)
    except:
        pass

print("   ✅ Endpoint scanning completed\n")
time.sleep(2)

# Attack 5: High Request Rate (SlowDOS simulation)
print("5️⃣  Launching High Request Rate attack (100 requests)...")
for i in range(100):
    try:
        requests.get(f"{BASE_URL}/", timeout=1)
        if (i + 1) % 20 == 0:
            print(f"   [{i+1}/100] Rapid requests sent...")
        time.sleep(0.1)
    except:
        pass

print("   ✅ High request rate attack completed\n")
time.sleep(2)

# Attack 6: Honeypot Triggers
print("6️⃣  Triggering Honeypots (10 attempts)...")
honeypots = [
    '/admin', '/phpmyadmin', '/.env', '/.git/config',
    '/wp-admin', '/backup.sql', '/config.php',
    '/.aws/credentials', '/debug', '/.ssh/id_rsa'
]

for i, endpoint in enumerate(honeypots, 1):
    try:
        r = requests.get(f"{BASE_URL}{endpoint}", timeout=2)
        print(f"   [{i}/10] Honeypot triggered: {endpoint}")
        time.sleep(0.5)
    except:
        pass

print("   ✅ Honeypot triggers completed\n")
time.sleep(2)

# Attack 7: User Agent Switching (Suspicious Behavior)
print("7️⃣  Launching User Agent Switching attack (20 requests)...")
user_agents = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    'curl/7.68.0',
    'python-requests/2.28.0',
    'Googlebot/2.1',
    'sqlmap/1.0',
    'Nikto/2.1.6',
    'Nmap Scripting Engine',
    'Metasploit',
    'Burp Suite',
    'OWASP ZAP'
]

for i in range(20):
    try:
        ua = random.choice(user_agents)
        requests.get(f"{BASE_URL}/", headers={'User-Agent': ua}, timeout=1)
        if (i + 1) % 5 == 0:
            print(f"   [{i+1}/20] Requests with different user agents...")
        time.sleep(0.3)
    except:
        pass

print("   ✅ User agent switching completed\n")
time.sleep(2)

# Final Status Check
print("8️⃣  Checking final security status...")
try:
    r = requests.get(f"{BASE_URL}/api/security/posture")
    data = r.json()
    
    print("\n" + "=" * 70)
    print("📊 FINAL SECURITY STATUS")
    print("=" * 70)
    print(f"   Active Incidents:        {data.get('active_incidents', 0)}")
    print(f"   Blocked IPs:             {data.get('blocked_ips', 0)}")
    print(f"   Honeypot Interactions:   {data.get('honeypot_interactions', 0)}")
    print(f"   Behavioral Profiles:     {data.get('behavioral_profiles', 0)}")
    print(f"   WAF Rules Active:        {data['waf_stats']['enabled_rules']}")
    print("=" * 70)
except Exception as e:
    print(f"   ❌ Error checking status: {e}")

print("\n✅ ATTACK SIMULATION COMPLETE!")
print("\n🎯 NOW CHECK YOUR DASHBOARD:")
print("   1. Refresh http://localhost:8501")
print("   2. Click on 'Threats' page")
print("   3. Click on 'Incidents' page")
print("   4. Click on 'Forensics' page")
print("   5. See all the detected attacks!")
print("=" * 70)
