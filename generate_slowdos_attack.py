"""
Generate REAL SlowDOS attacks that ML models will detect
Uses special headers to simulate slow connection characteristics
"""
import requests
import time

BASE_URL = "http://127.0.0.1:5000"

print("=" * 70)
print("🐌 SLOWDOS ATTACK SIMULATION")
print("=" * 70)
print("\nThis simulates REAL SlowDOS attacks with slow connection patterns")
print("that the ML models will detect as attacks.\n")

# SlowDOS Attack Pattern 1: Very slow requests
print("1️⃣  Sending SlowDOS requests (slow connection, low bandwidth)...")
for i in range(20):
    try:
        # Simulate SlowDOS characteristics using special headers
        headers = {
            'User-Agent': 'SlowHTTPTest/1.0',
            'X-Simulate-Request-Duration': '45.0',      # 45 seconds (very slow!)
            'X-Simulate-Connection-Duration': '50.0',   # 50 seconds connection
            'X-Simulate-Headers-Count': '150'           # Many headers (suspicious)
        }
        
        response = requests.get(
            f"{BASE_URL}/products",
            headers=headers,
            timeout=2
        )
        
        print(f"   [{i+1}/20] SlowDOS request sent (45s duration, 50s connection)")
        time.sleep(0.5)
        
    except requests.exceptions.Timeout:
        print(f"   [{i+1}/20] Request timed out (expected)")
    except Exception as e:
        print(f"   [{i+1}/20] Request sent")

print("   ✅ SlowDOS attack pattern 1 completed\n")
time.sleep(2)

# SlowDOS Attack Pattern 2: Slow headers
print("2️⃣  Sending Slow Header attacks...")
for i in range(15):
    try:
        headers = {
            'User-Agent': 'Slowloris/0.7',
            'X-Simulate-Request-Duration': '60.0',      # 60 seconds
            'X-Simulate-Connection-Duration': '55.0',   # 55 seconds
            'X-Simulate-Headers-Count': '200'           # Very many headers
        }
        
        response = requests.get(
            f"{BASE_URL}/cart",
            headers=headers,
            timeout=2
        )
        
        print(f"   [{i+1}/15] Slow header attack sent (60s duration)")
        time.sleep(0.5)
        
    except:
        print(f"   [{i+1}/15] Request sent")

print("   ✅ Slow header attack completed\n")
time.sleep(2)

# SlowDOS Attack Pattern 3: Slow POST
print("3️⃣  Sending Slow POST attacks...")
for i in range(10):
    try:
        headers = {
            'User-Agent': 'R-U-Dead-Yet/2.0',
            'X-Simulate-Request-Duration': '40.0',
            'X-Simulate-Connection-Duration': '45.0',
            'X-Simulate-Headers-Count': '180'
        }
        
        response = requests.post(
            f"{BASE_URL}/login",
            headers=headers,
            json={'username': 'test', 'password': 'test'},
            timeout=2
        )
        
        print(f"   [{i+1}/10] Slow POST attack sent")
        time.sleep(0.5)
        
    except:
        print(f"   [{i+1}/10] Request sent")

print("   ✅ Slow POST attack completed\n")
time.sleep(2)

# Check results
print("4️⃣  Checking detection results...")
try:
    response = requests.get(f"{BASE_URL}/api/security/posture")
    data = response.json()
    
    print("\n" + "=" * 70)
    print("📊 SECURITY STATUS AFTER SLOWDOS ATTACKS")
    print("=" * 70)
    print(f"   Behavioral Profiles:     {data.get('behavioral_profiles', 0)}")
    print(f"   Active Incidents:        {data.get('active_incidents', 0)}")
    print(f"   Blocked IPs:             {data.get('blocked_ips', 0)}")
    print("=" * 70)
    
except Exception as e:
    print(f"   Error: {e}")

print("\n✅ SLOWDOS ATTACK SIMULATION COMPLETE!")
print("\n🎯 NOW CHECK YOUR DASHBOARDS:")
print("   1. Main Dashboard (port 8503): http://localhost:8503")
print("      - Shows ALL events with ML detection results")
print("      - Look for 'attack' decisions with high confidence")
print("      - Read LLM explanations")
print("\n   2. App Dashboard (port 8502): http://localhost:8502")
print("      - Shows live alerts")
print("      - Filter by decision = 'attack'")
print("\n   3. Security Dashboard (port 8501): http://localhost:8501")
print("      - Overview page for metrics")
print("      - Threats page for visualization")
print("=" * 70)
