"""
Advanced Security Operations Dashboard
Real-time security monitoring and incident response interface
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import requests
import json


class SecurityDashboard:
    """Interactive security dashboard with real-time monitoring"""
    
    def __init__(self, api_base_url: str = 'http://127.0.0.1:5000/api/security'):
        self.api_base_url = api_base_url
    
    def run(self):
        """Main dashboard interface"""
        st.set_page_config(
            page_title="Security Operations Center",
            page_icon="🛡️",
            layout="wide"
        )
        
        st.title("🛡️ Security Operations Center")
        st.markdown("---")
        
        # Sidebar navigation
        page = st.sidebar.selectbox(
            "Navigation",
            ["Overview", "Honeypots", "Threats", "Incidents", "Anomaly Detection", "WAF", "Threat Intel", "Forensics", "Configuration"]
        )
        
        if page == "Overview":
            self.show_overview()
        elif page == "Honeypots":
            self.show_honeypots()
        elif page == "Threats":
            self.show_threats()
        elif page == "Incidents":
            self.show_incidents()
        elif page == "Anomaly Detection":
            self.show_anomaly_detection()
        elif page == "WAF":
            self.show_waf()
        elif page == "Threat Intel":
            self.show_threat_intel()
        elif page == "Forensics":
            self.show_forensics()
        elif page == "Configuration":
            self.show_configuration()
    
    def show_overview(self):
        """Security posture overview"""
        st.header("Security Posture Overview")
        
        try:
            from pathlib import Path
            
            # Read data directly from log files
            events_path = Path(__file__).parent.parent / 'logs' / 'events.jsonl'
            honeypot_path = Path(__file__).parent.parent / 'logs' / 'honeypot' / 'interactions.jsonl'
            blocklist_path = Path(__file__).parent.parent / 'logs' / 'blocklist.json'
            
            # Count active incidents (attacks)
            active_incidents = 0
            if events_path.exists():
                with open(events_path, 'r') as f:
                    for line in f:
                        try:
                            event = json.loads(line)
                            if event.get('decision', {}).get('decision') == 'attack':
                                active_incidents += 1
                        except:
                            pass
            
            # Count blocked IPs
            blocked_ips = 0
            if blocklist_path.exists():
                with open(blocklist_path, 'r') as f:
                    blocklist_data = json.load(f)
                    blocked_ips = len(blocklist_data.get('blocked_ips', []))
            
            # Count honeypot interactions (unique IPs)
            honeypot_ips = set()
            honeypot_total = 0
            if honeypot_path.exists():
                with open(honeypot_path, 'r') as f:
                    for line in f:
                        try:
                            interaction = json.loads(line)
                            honeypot_ips.add(interaction.get('ip'))
                            honeypot_total += 1
                        except:
                            pass
            
            # Key metrics
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric(
                    "Active Incidents",
                    active_incidents,
                    delta=None,
                    help="Total number of detected attacks"
                )
            
            with col2:
                st.metric(
                    "Blocked IPs",
                    blocked_ips,
                    delta=None,
                    help="Number of IPs currently blocked"
                )
            
            with col3:
                st.metric(
                    "Honeypot Interactions",
                    len(honeypot_ips),
                    delta=f"{honeypot_total} total hits",
                    help="Unique IPs that triggered honeypots"
                )
            
            with col4:
                st.metric(
                    "WAF Rules Active",
                    11,
                    delta=None,
                    help="Active Web Application Firewall rules"
                )
            
            st.markdown("---")
            
            # Honeypot details
            if honeypot_total > 0:
                st.subheader("🍯 Honeypot Activity")
                
                col1, col2 = st.columns(2)
                
                with col1:
                    st.metric("Total Honeypot Hits", honeypot_total)
                    st.metric("Unique Attacker IPs", len(honeypot_ips))
                
                with col2:
                    # Count by honeypot type
                    honeypot_types = {}
                    if honeypot_path.exists():
                        with open(honeypot_path, 'r') as f:
                            for line in f:
                                try:
                                    interaction = json.loads(line)
                                    htype = interaction.get('honeypot_type', 'unknown')
                                    honeypot_types[htype] = honeypot_types.get(htype, 0) + 1
                                except:
                                    pass
                    
                    st.write("**Most Targeted Honeypots:**")
                    for htype, count in sorted(honeypot_types.items(), key=lambda x: x[1], reverse=True)[:5]:
                        st.write(f"- {htype}: {count} hits")
                
                st.markdown("---")
            
            # Security recommendations
            st.subheader("🎯 Security Recommendations")
            
            recommendations = []
            
            if active_incidents > 100:
                recommendations.append("⚠️ High number of attacks detected. Consider implementing stricter rate limiting.")
            
            if blocked_ips > 50:
                recommendations.append("⚠️ Many IPs blocked. Review and consider geo-blocking or CDN protection.")
            
            if honeypot_total > 50:
                recommendations.append("⚠️ Significant honeypot activity detected. Active reconnaissance in progress.")
            
            if len(honeypot_ips) > 10:
                recommendations.append("⚠️ Multiple unique IPs hitting honeypots. Possible coordinated attack.")
            
            if not recommendations:
                recommendations.append("✅ Security posture looks good. Continue monitoring.")
            
            for rec in recommendations:
                if rec.startswith("⚠️"):
                    st.warning(rec)
                else:
                    st.success(rec)
            
        except Exception as e:
            st.error(f"Failed to load security posture: {str(e)}")
            import traceback
            st.code(traceback.format_exc())
    
    def show_honeypots(self):
        """Honeypot monitoring and analysis"""
        st.header("🍯 Honeypot System")
        
        try:
            from pathlib import Path
            honeypot_path = Path(__file__).parent.parent / 'logs' / 'honeypot' / 'interactions.jsonl'
            
            if not honeypot_path.exists():
                st.warning("No honeypot interactions logged yet. Honeypots are active and waiting for attackers.")
                st.info("**Active Honeypots:**\n- /admin\n- /phpmyadmin\n- /.env\n- /.git/config\n- /wp-admin\n- /backup.sql\n- /config.php\n- /.aws/credentials\n- /api/v1/users\n- /debug")
                return
            
            # Read all honeypot interactions
            interactions = []
            with open(honeypot_path, 'r') as f:
                for line in f:
                    try:
                        interactions.append(json.loads(line))
                    except:
                        pass
            
            if not interactions:
                st.info("No honeypot interactions yet.")
                return
            
            # Statistics
            st.subheader("📊 Honeypot Statistics")
            
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Interactions", len(interactions))
            
            with col2:
                unique_ips = len(set(i['ip'] for i in interactions))
                st.metric("Unique Attacker IPs", unique_ips)
            
            with col3:
                unique_paths = len(set(i['path'] for i in interactions))
                st.metric("Honeypots Triggered", unique_paths)
            
            with col4:
                # Count attack tools
                attack_tools = sum(1 for i in interactions if any(tool in i.get('user_agent', '').lower() 
                    for tool in ['sqlmap', 'nikto', 'nmap', 'metasploit', 'burp', 'zap']))
                st.metric("Known Attack Tools", attack_tools)
            
            st.markdown("---")
            
            # Honeypot hit distribution
            st.subheader("🎯 Most Targeted Honeypots")
            
            honeypot_counts = {}
            for interaction in interactions:
                path = interaction.get('path', 'unknown')
                honeypot_counts[path] = honeypot_counts.get(path, 0) + 1
            
            # Create bar chart
            df_honeypots = pd.DataFrame([
                {'Honeypot': path, 'Hits': count}
                for path, count in sorted(honeypot_counts.items(), key=lambda x: x[1], reverse=True)
            ])
            
            fig = px.bar(
                df_honeypots,
                x='Honeypot',
                y='Hits',
                title='Honeypot Interactions by Endpoint',
                color='Hits',
                color_continuous_scale='Reds'
            )
            st.plotly_chart(fig, use_container_width=True)
            
            st.markdown("---")
            
            # Top attackers
            st.subheader("🚨 Top Attacker IPs")
            
            ip_counts = {}
            ip_details = {}
            for interaction in interactions:
                ip = interaction.get('ip', 'unknown')
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
                if ip not in ip_details:
                    ip_details[ip] = {
                        'first_seen': interaction.get('timestamp'),
                        'user_agent': interaction.get('user_agent', 'unknown'),
                        'paths': []
                    }
                ip_details[ip]['paths'].append(interaction.get('path'))
                ip_details[ip]['last_seen'] = interaction.get('timestamp')
            
            top_attackers = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            
            for ip, count in top_attackers:
                with st.expander(f"🔴 {ip} - {count} interactions"):
                    details = ip_details[ip]
                    col1, col2 = st.columns(2)
                    with col1:
                        st.write(f"**First Seen:** {details['first_seen']}")
                        st.write(f"**Last Seen:** {details['last_seen']}")
                    with col2:
                        st.write(f"**User Agent:** {details['user_agent']}")
                        st.write(f"**Threat Score:** {count * 10}")
                    
                    st.write(f"**Targeted Honeypots:** {', '.join(set(details['paths']))}")
            
            st.markdown("---")
            
            # Recent interactions
            st.subheader("📋 Recent Honeypot Interactions (Last 50)")
            
            recent = interactions[-50:]
            df_recent = pd.DataFrame([{
                'Timestamp': i.get('timestamp'),
                'IP': i.get('ip'),
                'Path': i.get('path'),
                'Method': i.get('method'),
                'Honeypot Type': i.get('honeypot_type'),
                'User Agent': i.get('user_agent', '')[:50] + '...' if len(i.get('user_agent', '')) > 50 else i.get('user_agent', '')
            } for i in recent])
            
            st.dataframe(df_recent, use_container_width=True, height=400)
            
            st.markdown("---")
            
            # Attack tools detected
            st.subheader("🛠️ Attack Tools Detected")
            
            tools = {}
            for interaction in interactions:
                ua = interaction.get('user_agent', '').lower()
                if 'sqlmap' in ua:
                    tools['SQLMap (SQL Injection)'] = tools.get('SQLMap (SQL Injection)', 0) + 1
                elif 'nikto' in ua:
                    tools['Nikto (Web Scanner)'] = tools.get('Nikto (Web Scanner)', 0) + 1
                elif 'nmap' in ua:
                    tools['Nmap (Port Scanner)'] = tools.get('Nmap (Port Scanner)', 0) + 1
                elif 'metasploit' in ua:
                    tools['Metasploit (Exploit Framework)'] = tools.get('Metasploit (Exploit Framework)', 0) + 1
                elif 'burp' in ua:
                    tools['Burp Suite (Proxy)'] = tools.get('Burp Suite (Proxy)', 0) + 1
                elif 'zap' in ua or 'owasp' in ua:
                    tools['OWASP ZAP (Scanner)'] = tools.get('OWASP ZAP (Scanner)', 0) + 1
                elif 'python-requests' in ua or 'curl' in ua:
                    tools['Script/Automation'] = tools.get('Script/Automation', 0) + 1
            
            if tools:
                for tool, count in sorted(tools.items(), key=lambda x: x[1], reverse=True):
                    st.write(f"- **{tool}**: {count} interactions")
            else:
                st.info("No known attack tools detected yet.")
        
        except Exception as e:
            st.error(f"Failed to load honeypot data: {str(e)}")
            import traceback
            st.code(traceback.format_exc())
    
    def show_threats(self):
        """Real-time threat monitoring"""
        st.header("🚨 Detected Attacks")
        
        try:
            # Read from events log directly
            import os
            from pathlib import Path
            
            events_path = Path(__file__).parent.parent / 'logs' / 'events.jsonl'
            
            if not events_path.exists():
                st.warning("No events log found. Generate some traffic first.")
                return
            
            # Read all events
            events = []
            with open(events_path, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        # Only show attacks
                        if event.get('decision', {}).get('decision') == 'attack':
                            events.append({
                                'timestamp': event.get('timestamp'),
                                'ip': event.get('src_ip'),
                                'path': event.get('path'),
                                'confidence': round(event.get('decision', {}).get('confidence', 0), 3),
                                'duration': round(event.get('features', {}).get('request_duration_sec', 0), 2),
                                'explanation': event.get('explanation', '')[:100] + '...'
                            })
                    except:
                        pass
            
            if events:
                # Show last 100 attacks
                recent_attacks = events[-100:]
                df = pd.DataFrame(recent_attacks)
                
                st.success(f"Found {len(events)} total attacks. Showing last {len(recent_attacks)}.")
                
                # Threat visualization
                fig = px.bar(
                    df,
                    x='timestamp',
                    y='confidence',
                    color='ip',
                    title='Attack Confidence Over Time',
                    labels={'confidence': 'Confidence Score', 'timestamp': 'Time'}
                )
                st.plotly_chart(fig, use_container_width=True)
                
                # Threat table
                st.dataframe(df, use_container_width=True, height=400)
                
                # Show detailed explanation for selected attack
                st.subheader("Attack Details")
                if len(recent_attacks) > 0:
                    selected_idx = st.selectbox("Select attack to view details:", range(len(recent_attacks)), format_func=lambda x: f"Attack {x+1}: {recent_attacks[x]['ip']} - {recent_attacks[x]['path']}")
                    selected = recent_attacks[selected_idx]
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        st.metric("Confidence", f"{selected['confidence']:.1%}")
                        st.metric("Duration", f"{selected['duration']}s")
                    with col2:
                        st.metric("IP Address", selected['ip'])
                        st.metric("Path", selected['path'])
                    
                    st.text_area("Explanation", selected['explanation'], height=100)
            else:
                st.info("No attacks detected yet. All traffic appears benign.")
        
        except Exception as e:
            st.error(f"Failed to load threats: {str(e)}")
    
    def show_incidents(self):
        """Incident management interface"""
        st.header("📋 Security Incidents")
        
        st.info("💡 Showing auto-generated incidents from detected attacks")
        
        try:
            from pathlib import Path
            events_path = Path(__file__).parent.parent / 'logs' / 'events.jsonl'
            
            if not events_path.exists():
                st.warning("No incident data available")
                return
            
            # Create incidents from attack events
            incidents = []
            attack_count = 0
            
            with open(events_path, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if event.get('decision', {}).get('decision') == 'attack':
                            attack_count += 1
                            # Create incident-like structure
                            confidence = event.get('decision', {}).get('confidence', 0)
                            severity = 'critical' if confidence > 0.8 else 'high' if confidence > 0.6 else 'medium'
                            
                            incidents.append({
                                'incident_id': f'INC-{attack_count:04d}',
                                'type': 'SlowDOS Attack',
                                'severity': severity,
                                'status': 'detected',
                                'created_at': event.get('timestamp'),
                                'src_ip': event.get('src_ip'),
                                'path': event.get('path'),
                                'confidence': round(confidence, 3),
                                'duration': round(event.get('features', {}).get('request_duration_sec', 0), 2)
                            })
                    except:
                        pass
            
            incidents = incidents  # Use all incidents
            
            if incidents:
                st.success(f"📊 Total Incidents: {len(incidents)}")
                
                # Statistics
                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    critical = sum(1 for i in incidents if i['severity'] == 'critical')
                    st.metric("Critical", critical)
                with col2:
                    high = sum(1 for i in incidents if i['severity'] == 'high')
                    st.metric("High", high)
                with col3:
                    medium = sum(1 for i in incidents if i['severity'] == 'medium')
                    st.metric("Medium", medium)
                with col4:
                    unique_ips = len(set(i['src_ip'] for i in incidents))
                    st.metric("Unique IPs", unique_ips)
                
                # Filters
                st.subheader("Filter Incidents")
                col1, col2 = st.columns(2)
                with col1:
                    severity_filter = st.multiselect(
                        "Severity",
                        options=['critical', 'high', 'medium', 'low'],
                        default=['critical', 'high']
                    )
                with col2:
                    show_count = st.slider("Show last N incidents", 10, 100, 50)
                
                # Filter and show
                filtered = [i for i in incidents if i['severity'] in severity_filter]
                recent = filtered[-show_count:]
                
                # Display as table
                st.subheader(f"Showing {len(recent)} Incidents")
                df = pd.DataFrame(recent)
                st.dataframe(df, use_container_width=True, height=400)
                
                # Show details for selected incident
                if recent:
                    st.subheader("Incident Details")
                    selected_idx = st.selectbox(
                        "Select incident:",
                        range(len(recent)),
                        format_func=lambda x: f"{recent[x]['incident_id']} - {recent[x]['severity'].upper()}"
                    )
                    
                    selected = recent[selected_idx]
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        st.metric("Severity", selected['severity'].upper())
                    with col2:
                        st.metric("Confidence", f"{selected['confidence']:.1%}")
                    with col3:
                        st.metric("Duration", f"{selected['duration']}s")
                    
                    st.write(f"**IP Address:** {selected['src_ip']}")
                    st.write(f"**Path:** {selected['path']}")
                    st.write(f"**Time:** {selected['created_at']}")
            else:
                st.info("No incidents detected yet")
        
        except Exception as e:
            st.error(f"Failed to load incidents: {str(e)}")
    
    def show_incident_details(self, incident_id: str):
        """Show detailed incident information"""
        try:
            response = requests.get(f"{self.api_base_url}/incidents/{incident_id}")
            data = response.json()
            
            st.json(data)
        except Exception as e:
            st.error(f"Failed to load incident details: {str(e)}")
    
    def close_incident(self, incident_id: str):
        """Close an incident"""
        resolution = st.text_area("Resolution Notes")
        if st.button("Confirm Close"):
            try:
                response = requests.post(
                    f"{self.api_base_url}/incidents/{incident_id}/close",
                    json={'resolution': resolution}
                )
                st.success(f"Incident {incident_id} closed")
            except Exception as e:
                st.error(f"Failed to close incident: {str(e)}")
    
    def show_waf(self):
        """WAF management interface"""
        st.header("🛡️ Web Application Firewall")
        
        try:
            # WAF rules
            st.subheader("WAF Rules")
            response = requests.get(f"{self.api_base_url}/waf/rules")
            data = response.json()
            rules = data.get('rules', [])
            
            if rules:
                df = pd.DataFrame(rules)
                st.dataframe(df, use_container_width=True)
            
            # Blocklist management
            st.subheader("IP Blocklist")
            blocklist_response = requests.get(f"{self.api_base_url}/blocklist")
            blocklist_data = blocklist_response.json()
            blocked_ips = blocklist_data.get('blocked_ips', [])
            
            st.write(f"**Total Blocked IPs:** {len(blocked_ips)}")
            
            if blocked_ips:
                st.write(blocked_ips)
            
            # Add IP to blocklist
            st.subheader("Block IP Address")
            ip_to_block = st.text_input("IP Address")
            if st.button("Block IP"):
                if ip_to_block:
                    try:
                        requests.post(
                            f"{self.api_base_url}/blocklist",
                            json={'ip': ip_to_block}
                        )
                        st.success(f"Blocked {ip_to_block}")
                    except Exception as e:
                        st.error(f"Failed to block IP: {str(e)}")
        
        except Exception as e:
            st.error(f"Failed to load WAF data: {str(e)}")
    
    def show_threat_intel(self):
        """Threat intelligence interface"""
        st.header("🔍 Threat Intelligence")
        
        st.subheader("IP Reputation Lookup")
        ip_to_check = st.text_input("Enter IP Address")
        
        if st.button("Check Reputation"):
            if ip_to_check:
                try:
                    response = requests.get(f"{self.api_base_url}/threat-intel/{ip_to_check}")
                    reputation = response.json()
                    
                    col1, col2, col3 = st.columns(3)
                    
                    with col1:
                        st.metric("Risk Score", f"{reputation.get('risk_score', 0):.1f}/10")
                    
                    with col2:
                        is_malicious = reputation.get('is_known_malicious', False)
                        st.metric("Known Malicious", "Yes" if is_malicious else "No")
                    
                    with col3:
                        is_tor = reputation.get('tor_exit_node', False)
                        st.metric("Tor Exit Node", "Yes" if is_tor else "No")
                    
                    st.json(reputation)
                
                except Exception as e:
                    st.error(f"Failed to check reputation: {str(e)}")
    
    def show_anomaly_detection(self):
        """Behavioral anomaly detection interface"""
        st.header("🔍 Anomaly Detection & Behavioral Analysis")
        
        try:
            from pathlib import Path
            from collections import defaultdict
            events_path = Path(__file__).parent.parent / 'logs' / 'events.jsonl'
            
            if not events_path.exists():
                st.warning("No behavioral data available. Generate some traffic first.")
                return
            
            # Build behavioral profiles from events
            profiles = defaultdict(lambda: {
                'request_count': 0,
                'error_count': 0,
                'paths': set(),
                'user_agents': set(),
                'methods': set(),
                'timestamps': [],
                'durations': [],
                'status_codes': []
            })
            
            with open(events_path, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        ip = event.get('src_ip')
                        
                        profile = profiles[ip]
                        profile['request_count'] += 1
                        
                        status = event.get('status_code', 200)
                        if status >= 400:
                            profile['error_count'] += 1
                        
                        profile['paths'].add(event.get('path', '/'))
                        profile['user_agents'].add(event.get('user_agent', 'unknown'))
                        profile['methods'].add(event.get('method', 'GET'))
                        profile['timestamps'].append(event.get('timestamp'))
                        profile['durations'].append(event.get('features', {}).get('request_duration_sec', 0))
                        profile['status_codes'].append(status)
                    except:
                        pass
            
            if not profiles:
                st.info("No behavioral profiles available yet")
                return
            
            # Calculate anomaly scores
            anomalies = []
            for ip, profile in profiles.items():
                anomaly_score = 0.0
                detected_anomalies = []
                
                # High request rate
                if profile['request_count'] > 100:
                    anomaly_score += 0.3
                    detected_anomalies.append(f"High request rate ({profile['request_count']} requests)")
                
                # High error rate
                error_rate = profile['error_count'] / max(profile['request_count'], 1)
                if error_rate > 0.5:
                    anomaly_score += 0.2
                    detected_anomalies.append(f"High error rate ({error_rate:.1%})")
                
                # User agent switching
                ua_count = len(profile['user_agents'])
                if ua_count > 5:
                    anomaly_score += 0.15
                    detected_anomalies.append(f"User agent switching ({ua_count} different UAs)")
                
                # Endpoint scanning
                path_count = len(profile['paths'])
                if path_count > 50:
                    anomaly_score += 0.35
                    detected_anomalies.append(f"Endpoint scanning ({path_count} unique paths)")
                elif path_count > 20:
                    anomaly_score += 0.2
                    detected_anomalies.append(f"High endpoint diversity ({path_count} paths)")
                
                # Slow request pattern (potential SlowDOS)
                avg_duration = sum(profile['durations']) / len(profile['durations']) if profile['durations'] else 0
                if avg_duration > 5.0:
                    anomaly_score += 0.25
                    detected_anomalies.append(f"Slow requests (avg {avg_duration:.1f}s)")
                
                if anomaly_score > 0 or detected_anomalies:
                    anomalies.append({
                        'ip': ip,
                        'anomaly_score': min(1.0, anomaly_score),
                        'request_count': profile['request_count'],
                        'error_rate': error_rate,
                        'endpoint_diversity': path_count,
                        'user_agents': ua_count,
                        'avg_duration': avg_duration,
                        'anomalies': detected_anomalies
                    })
            
            # Sort by anomaly score
            anomalies.sort(key=lambda x: x['anomaly_score'], reverse=True)
            
            # Overview metrics
            st.subheader("📊 Behavioral Analysis Overview")
            
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Entities", len(profiles))
            with col2:
                st.metric("Anomalous Entities", len(anomalies))
            with col3:
                high_risk = sum(1 for a in anomalies if a['anomaly_score'] > 0.7)
                st.metric("High Risk", high_risk)
            with col4:
                if anomalies:
                    max_score = max(a['anomaly_score'] for a in anomalies)
                    st.metric("Max Anomaly Score", f"{max_score:.2f}")
                else:
                    st.metric("Max Anomaly Score", "0.00")
            
            st.markdown("---")
            
            # Anomaly score distribution
            if anomalies:
                st.subheader("🎯 Anomaly Score Distribution")
                
                df_scores = pd.DataFrame([{
                    'IP': a['ip'],
                    'Anomaly Score': a['anomaly_score'],
                    'Requests': a['request_count']
                } for a in anomalies[:20]])
                
                fig = px.bar(
                    df_scores,
                    x='IP',
                    y='Anomaly Score',
                    color='Anomaly Score',
                    color_continuous_scale='Reds',
                    title='Top 20 Anomalous IPs',
                    hover_data=['Requests']
                )
                st.plotly_chart(fig, use_container_width=True)
                
                st.markdown("---")
                
                # Top anomalous entities
                st.subheader("🚨 Top Anomalous Entities")
                
                for anomaly in anomalies[:10]:
                    risk_level = "🔴 CRITICAL" if anomaly['anomaly_score'] > 0.8 else "🟠 HIGH" if anomaly['anomaly_score'] > 0.6 else "🟡 MEDIUM"
                    
                    with st.expander(f"{risk_level} - {anomaly['ip']} (Score: {anomaly['anomaly_score']:.2f})"):
                        col1, col2, col3 = st.columns(3)
                        
                        with col1:
                            st.metric("Total Requests", anomaly['request_count'])
                            st.metric("Error Rate", f"{anomaly['error_rate']:.1%}")
                        
                        with col2:
                            st.metric("Unique Paths", anomaly['endpoint_diversity'])
                            st.metric("User Agents", anomaly['user_agents'])
                        
                        with col3:
                            st.metric("Avg Duration", f"{anomaly['avg_duration']:.2f}s")
                            st.metric("Anomaly Score", f"{anomaly['anomaly_score']:.2f}")
                        
                        st.write("**Detected Anomalies:**")
                        for anom in anomaly['anomalies']:
                            st.write(f"- {anom}")
                
                st.markdown("---")
                
                # Request rate analysis
                st.subheader("📈 Request Rate Analysis")
                
                rate_data = []
                for ip, profile in sorted(profiles.items(), key=lambda x: x[1]['request_count'], reverse=True)[:15]:
                    rate_data.append({
                        'IP': ip,
                        'Requests': profile['request_count'],
                        'Errors': profile['error_count'],
                        'Unique Paths': len(profile['paths'])
                    })
                
                df_rates = pd.DataFrame(rate_data)
                
                fig = go.Figure()
                fig.add_trace(go.Bar(name='Total Requests', x=df_rates['IP'], y=df_rates['Requests']))
                fig.add_trace(go.Bar(name='Errors', x=df_rates['IP'], y=df_rates['Errors']))
                fig.update_layout(title='Request Volume by IP (Top 15)', barmode='group')
                st.plotly_chart(fig, use_container_width=True)
                
                st.markdown("---")
                
                # Endpoint diversity analysis
                st.subheader("🗺️ Endpoint Diversity Analysis")
                
                diversity_data = []
                for ip, profile in sorted(profiles.items(), key=lambda x: len(x[1]['paths']), reverse=True)[:15]:
                    diversity_data.append({
                        'IP': ip,
                        'Unique Paths': len(profile['paths']),
                        'Requests': profile['request_count']
                    })
                
                df_diversity = pd.DataFrame(diversity_data)
                
                fig = px.scatter(
                    df_diversity,
                    x='Requests',
                    y='Unique Paths',
                    size='Unique Paths',
                    color='Unique Paths',
                    hover_data=['IP'],
                    title='Endpoint Scanning Detection (High diversity = scanning behavior)',
                    color_continuous_scale='Reds'
                )
                st.plotly_chart(fig, use_container_width=True)
                
                st.info("💡 IPs with high endpoint diversity relative to request count may be performing reconnaissance or scanning.")
                
            else:
                st.success("✅ No behavioral anomalies detected. All traffic appears normal.")
        
        except Exception as e:
            st.error(f"Failed to load anomaly detection data: {str(e)}")
            import traceback
            st.code(traceback.format_exc())
    
    def show_forensics(self):
        """Digital forensics interface"""
        st.header("🔬 Digital Forensics")
        
        st.subheader("Attack Evidence & Analysis")
        
        try:
            from pathlib import Path
            events_path = Path(__file__).parent.parent / 'logs' / 'events.jsonl'
            
            if not events_path.exists():
                st.warning("No forensics data available")
                return
            
            # Read attack events for forensics
            attacks = []
            with open(events_path, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if event.get('decision', {}).get('decision') == 'attack':
                            attacks.append({
                                'timestamp': event.get('timestamp'),
                                'src_ip': event.get('src_ip'),
                                'method': event.get('method'),
                                'path': event.get('path'),
                                'status': event.get('status_code'),
                                'confidence': round(event.get('decision', {}).get('confidence', 0), 3),
                                'duration': round(event.get('features', {}).get('request_duration_sec', 0), 2),
                                'headers': event.get('features', {}).get('headers_count', 0),
                            })
                    except:
                        pass
            
            if attacks:
                st.success(f"📊 Total Attack Evidence Collected: {len(attacks)}")
                
                # Show statistics
                col1, col2, col3 = st.columns(3)
                with col1:
                    unique_ips = len(set(a['src_ip'] for a in attacks))
                    st.metric("Unique Attacker IPs", unique_ips)
                with col2:
                    avg_confidence = sum(a['confidence'] for a in attacks) / len(attacks)
                    st.metric("Avg Confidence", f"{avg_confidence:.2%}")
                with col3:
                    avg_duration = sum(a['duration'] for a in attacks) / len(attacks)
                    st.metric("Avg Attack Duration", f"{avg_duration:.1f}s")
                
                # Show recent attacks
                st.subheader("Recent Attack Evidence (Last 50)")
                recent = attacks[-50:]
                df = pd.DataFrame(recent)
                st.dataframe(df, use_container_width=True, height=400)
                
                # Attack timeline
                st.subheader("Attack Timeline")
                st.write(f"First Attack: {attacks[0]['timestamp']}")
                st.write(f"Latest Attack: {attacks[-1]['timestamp']}")
                st.write(f"Total Duration: {len(attacks)} attacks detected")
                
            else:
                st.info("No attack evidence collected yet")
        
        except Exception as e:
            st.error(f"Failed to load forensics data: {str(e)}")
    
    def show_configuration(self):
        """Security configuration interface"""
        st.header("⚙️ Security Configuration")
        
        st.info("💡 Cryptographic operations using local CryptoEngine (no API server required)")
        
        # Initialize crypto engine
        try:
            from pathlib import Path
            import sys
            # Add parent directory to path to import security modules
            parent_dir = str(Path(__file__).parent.parent)
            if parent_dir not in sys.path:
                sys.path.insert(0, parent_dir)
            
            from security.crypto_engine import CryptoEngine
            crypto = CryptoEngine()
            
            st.success("✅ CryptoEngine initialized successfully")
            
        except Exception as e:
            st.error(f"Failed to initialize CryptoEngine: {str(e)}")
            st.info("Make sure the security module is available in the parent directory")
            return
        
        st.markdown("---")
        
        # Data encryption
        st.subheader("🔐 AES-256-GCM Encryption")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Encrypt Data**")
            plaintext = st.text_area("Plaintext to Encrypt", height=100, key="encrypt_input")
            if st.button("🔒 Encrypt", key="encrypt_btn"):
                if plaintext:
                    try:
                        encrypted = crypto.encrypt_aes_gcm(plaintext.encode())
                        st.success("✅ Encryption successful!")
                        st.json(encrypted)
                        
                        # Show encrypted data size
                        import base64
                        ciphertext_bytes = base64.b64decode(encrypted['ciphertext'])
                        st.info(f"Original size: {len(plaintext)} bytes → Encrypted size: {len(ciphertext_bytes)} bytes")
                    except Exception as e:
                        st.error(f"Encryption failed: {str(e)}")
                        import traceback
                        st.code(traceback.format_exc())
                else:
                    st.warning("Please enter text to encrypt")
        
        with col2:
            st.write("**Decrypt Data**")
            st.write("Paste the JSON output from encryption:")
            decrypt_input = st.text_area("Encrypted JSON", height=100, key="decrypt_input", 
                                        placeholder='{"ciphertext": "...", "nonce": "...", "tag": "..."}')
            if st.button("🔓 Decrypt", key="decrypt_btn"):
                if decrypt_input:
                    try:
                        encrypted_data = json.loads(decrypt_input)
                        decrypted = crypto.decrypt_aes_gcm(encrypted_data)
                        st.success("✅ Decryption successful!")
                        st.code(decrypted.decode('utf-8'))
                    except json.JSONDecodeError:
                        st.error("Invalid JSON format")
                    except Exception as e:
                        st.error(f"Decryption failed: {str(e)}")
                        import traceback
                        st.code(traceback.format_exc())
                else:
                    st.warning("Please enter encrypted data")
        
        st.markdown("---")
        
        # JWT token generation
        st.subheader("🎫 JWT Token Management")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Generate JWT Token**")
            payload_str = st.text_area(
                "Payload (JSON)", 
                value='{"user_id": "123", "role": "admin", "permissions": ["read", "write"]}',
                height=100,
                key="jwt_payload"
            )
            expiry = st.number_input("Expiry (hours)", min_value=1, max_value=720, value=24, key="jwt_expiry")
            
            if st.button("🎫 Generate Token", key="jwt_generate"):
                try:
                    payload = json.loads(payload_str)
                    token = crypto.generate_jwt(payload, expiry_hours=expiry)
                    st.success("✅ Token generated successfully!")
                    st.code(token, language=None)
                    
                    # Show token info
                    st.info(f"Token expires in {expiry} hours")
                    st.write(f"Token length: {len(token)} characters")
                    
                    # Show payload preview
                    with st.expander("View Payload"):
                        st.json(payload)
                        
                except json.JSONDecodeError:
                    st.error("Invalid JSON format in payload")
                except Exception as e:
                    st.error(f"Token generation failed: {str(e)}")
                    import traceback
                    st.code(traceback.format_exc())
        
        with col2:
            st.write("**Verify JWT Token**")
            token_input = st.text_area(
                "JWT Token to Verify",
                height=100,
                key="jwt_verify_input",
                placeholder="Paste JWT token here..."
            )
            
            if st.button("✅ Verify Token", key="jwt_verify"):
                if token_input:
                    try:
                        payload = crypto.verify_jwt(token_input.strip())
                        if payload:
                            st.success("✅ Token is valid!")
                            st.json(payload)
                            
                            # Show expiry info
                            if 'exp' in payload:
                                from datetime import datetime
                                exp_time = datetime.fromtimestamp(payload['exp'])
                                now = datetime.now()
                                if exp_time > now:
                                    time_left = exp_time - now
                                    st.info(f"⏰ Token expires in {time_left}")
                                else:
                                    st.warning("⚠️ Token has expired")
                        else:
                            st.error("❌ Token is invalid or expired")
                    except Exception as e:
                        st.error(f"Token verification failed: {str(e)}")
                        import traceback
                        st.code(traceback.format_exc())
                else:
                    st.warning("Please enter a token to verify")
        
        st.markdown("---")
        
        # Digital signatures
        st.subheader("✍️ Digital Signatures (RSA)")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Sign Data**")
            sign_data = st.text_area("Data to Sign", height=80, key="sign_input")
            if st.button("✍️ Sign", key="sign_btn"):
                if sign_data:
                    try:
                        signature = crypto.sign_data(sign_data.encode())
                        st.success("✅ Signature generated!")
                        st.code(signature, language=None)
                        st.info(f"Signature length: {len(signature)} characters")
                    except Exception as e:
                        st.error(f"Signing failed: {str(e)}")
                else:
                    st.warning("Please enter data to sign")
        
        with col2:
            st.write("**Verify Signature**")
            verify_data = st.text_area("Original Data", height=40, key="verify_data")
            verify_sig = st.text_area("Signature", height=40, key="verify_sig")
            if st.button("✅ Verify Signature", key="verify_sig_btn"):
                if verify_data and verify_sig:
                    try:
                        is_valid = crypto.verify_signature(verify_data.encode(), verify_sig.strip())
                        if is_valid:
                            st.success("✅ Signature is valid!")
                        else:
                            st.error("❌ Signature is invalid!")
                    except Exception as e:
                        st.error(f"Verification failed: {str(e)}")
                else:
                    st.warning("Please enter both data and signature")
        
        st.markdown("---")
        
        # Key information
        st.subheader("🔑 Cryptographic Key Information")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("Algorithm", "AES-256-GCM")
            st.metric("Key Size", "256 bits")
        
        with col2:
            st.metric("Signature Algorithm", "RSA-4096")
            st.metric("Hash Function", "SHA-256")
        
        with col3:
            st.metric("JWT Algorithm", "RS256")
            st.metric("Key Storage", "Local Files")
        
        with st.expander("🔐 Security Best Practices"):
            st.markdown("""
            **Encryption:**
            - AES-256-GCM provides authenticated encryption
            - Nonce is randomly generated for each encryption
            - Tag ensures data integrity and authenticity
            
            **JWT Tokens:**
            - Signed with RSA-4096 private key
            - Cannot be forged without private key
            - Include expiration time for security
            
            **Digital Signatures:**
            - RSA-4096 with SHA-256 hashing
            - Provides non-repudiation
            - Verifiable with public key only
            
            **Key Management:**
            - Keys stored in `security/keys/` directory
            - Private keys should be protected with file permissions
            - Consider using HSM for production environments
            """)
        
        st.markdown("---")
        
        # Quick test
        st.subheader("🧪 Quick Crypto Test")
        if st.button("🚀 Run Full Crypto Test"):
            with st.spinner("Running cryptographic tests..."):
                test_results = []
                
                # Test 1: Encryption/Decryption
                try:
                    test_data = "Hello, World! 🔐"
                    encrypted = crypto.encrypt_aes_gcm(test_data.encode())
                    decrypted = crypto.decrypt_aes_gcm(encrypted)
                    assert decrypted.decode() == test_data
                    test_results.append(("✅ AES Encryption/Decryption", "PASS"))
                except Exception as e:
                    test_results.append(("❌ AES Encryption/Decryption", f"FAIL: {str(e)}"))
                
                # Test 2: JWT Generation/Verification
                try:
                    test_payload = {"test": "data", "user_id": 999}
                    token = crypto.generate_jwt(test_payload, expiry_hours=1)
                    verified = crypto.verify_jwt(token)
                    assert verified is not None
                    assert verified['test'] == 'data'
                    test_results.append(("✅ JWT Generation/Verification", "PASS"))
                except Exception as e:
                    test_results.append(("❌ JWT Generation/Verification", f"FAIL: {str(e)}"))
                
                # Test 3: Digital Signatures
                try:
                    test_message = "Test message for signing"
                    signature = crypto.sign_data(test_message.encode())
                    is_valid = crypto.verify_signature(test_message.encode(), signature)
                    assert is_valid == True
                    test_results.append(("✅ Digital Signatures", "PASS"))
                except Exception as e:
                    test_results.append(("❌ Digital Signatures", f"FAIL: {str(e)}"))
                
                # Test 4: HMAC
                try:
                    test_msg = "Test HMAC message"
                    hmac_sig = crypto.hmac_sign(test_msg)
                    assert len(hmac_sig) > 0
                    test_results.append(("✅ HMAC Signing", "PASS"))
                except Exception as e:
                    test_results.append(("❌ HMAC Signing", f"FAIL: {str(e)}"))
                
                # Display results
                st.success("🎉 Crypto tests completed!")
                for test_name, result in test_results:
                    if "PASS" in result:
                        st.success(f"{test_name}: {result}")
                    else:
                        st.error(f"{test_name}: {result}")
                
                # Summary
                passed = sum(1 for _, r in test_results if "PASS" in r)
                total = len(test_results)
                st.metric("Test Results", f"{passed}/{total} passed")


if __name__ == "__main__":
    dashboard = SecurityDashboard()
    dashboard.run()
