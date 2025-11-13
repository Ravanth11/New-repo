"""
Quick verification of detected attacks
"""
import json

print("=" * 70)
print("🔍 VERIFYING DETECTED ATTACKS")
print("=" * 70)

# Read events
events = []
attacks = []

with open('logs/events.jsonl', 'r') as f:
    for line in f:
        try:
            event = json.loads(line)
            events.append(event)
            if event.get('decision', {}).get('decision') == 'attack':
                attacks.append(event)
        except:
            pass

print(f"\n📊 STATISTICS:")
print(f"   Total Events: {len(events)}")
print(f"   Attacks Detected: {len(attacks)}")
print(f"   Detection Rate: {(len(attacks)/len(events)*100):.2f}%")

print(f"\n🎯 LAST 5 DETECTED ATTACKS:")
for i, attack in enumerate(attacks[-5:], 1):
    print(f"\n   Attack #{len(attacks)-5+i}:")
    print(f"   - Time: {attack.get('timestamp')}")
    print(f"   - IP: {attack.get('src_ip')}")
    print(f"   - Path: {attack.get('path')}")
    print(f"   - Confidence: {attack.get('decision', {}).get('confidence', 0):.3f}")
    print(f"   - Duration: {attack.get('features', {}).get('request_duration_sec', 0):.1f}s")
    print(f"   - Explanation: {attack.get('explanation', '')[:80]}...")

print("\n" + "=" * 70)
print("✅ VERIFICATION COMPLETE")
print("=" * 70)
print("\n🎯 TO SEE THESE ATTACKS IN DASHBOARDS:")
print("\n1. Main Dashboard (BEST): http://localhost:8503")
print("   - Shows ALL events in a table")
print("   - Filter/scroll to see 'attack' decisions")
print("\n2. Security Dashboard: http://localhost:8501")
print("   - Click 'Threats' in left sidebar")
print("   - Should show all 529 attacks")
print("\n3. App Dashboard: http://localhost:8502")
print("   - Shows live alerts table")
print("=" * 70)
