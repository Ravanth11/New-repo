"""
Quick Attack Test Script
Run this to test the security system
"""
import requests
import time

BASE_URL = "http://127.0.0.1:5000"

print("=" * 60)
print("🎯 SECURITY SYSTEM TEST")
print("=" * 60)

# Test 1: Normal Request
print("\n1️⃣  Testing normal request...")
try:
    r = requests.get(f"{BASE_URL}/")
    print(f"   ✅ Status: {r.status_code} - Normal traffic allowed")
except Exception as e:
    print(f"   ❌ Error: {e}")

time.sleep(1)

# Test 2: SQL Injection
print("\n2️⃣  Testing SQL Injection attack...")
try:
    r = requests.get(f"{BASE_URL}/product/1?id=1' UNION SELECT * FROM users--")
    print(f"   Status: {r.status_code}")
    if r.status_code == 403:
        print("   ✅ BLOCKED by WAF!")
    else:
        print("   ⚠️  Request passed (check WAF rules)")
except Exception as e:
    print(f"   ❌ Error: {e}")

time.sleep(1)

# Test 3: XSS Attack
print("\n3️⃣  Testing XSS attack...")
try:
    r = requests.get(f"{BASE_URL}/?search=<script>alert(1)</script>")
    print(f"   Status: {r.status_code}")
    if r.status_code == 403:
        print("   ✅ BLOCKED by WAF!")
    else:
        print("   ⚠️  Request passed (check WAF rules)")
except Exception as e:
    print(f"   ❌ Error: {e}")

time.sleep(1)

# Test 4: Honeypot
print("\n4️⃣  Testing honeypot endpoint...")
try:
    r = requests.get(f"{BASE_URL}/admin")
    print(f"   Status: {r.status_code}")
    if "admin" in r.text.lower() or "login" in r.text.lower():
        print("   ✅ TRAPPED! Honeypot returned fake page")
    else:
        print(f"   Response: {r.text[:100]}")
except Exception as e:
    print(f"   ❌ Error: {e}")

time.sleep(1)

# Test 5: High Request Rate
print("\n5️⃣  Testing high request rate (50 requests)...")
try:
    for i in range(50):
        requests.get(f"{BASE_URL}/", timeout=1)
    print("   ✅ Sent 50 rapid requests")
    print("   Check dashboard for behavioral anomaly detection")
except Exception as e:
    print(f"   ❌ Error: {e}")

time.sleep(1)

# Test 6: Check Security Status
print("\n6️⃣  Checking security posture...")
try:
    r = requests.get(f"{BASE_URL}/api/security/posture")
    data = r.json()
    print(f"   Active Incidents: {data['active_incidents']}")
    print(f"   Blocked IPs: {data['blocked_ips']}")
    print(f"   Honeypot Interactions: {data['honeypot_interactions']}")
    print(f"   WAF Rules Active: {data['waf_stats']['enabled_rules']}")
except Exception as e:
    print(f"   ❌ Error: {e}")

print("\n" + "=" * 60)
print("✅ TEST COMPLETE!")
print("=" * 60)
print("\n📊 Now check the dashboard at: http://localhost:8501")
print("   - Overview page for security metrics")
print("   - Incidents page for detected attacks")
print("   - Threats page for threat visualization")
print("=" * 60)
