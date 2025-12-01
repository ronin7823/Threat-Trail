"""
Event Correlator Module
Correlates events across different log sources to identify attack patterns
"""

from typing import List, Dict, Any
from datetime import datetime, timedelta
from collections import defaultdict


class EventCorrelator:
    def __init__(self):
        self.correlation_rules = {
            'failed_login_brute_force': self._detect_brute_force,
            'privilege_escalation': self._detect_privilege_escalation,
            'lateral_movement': self._detect_lateral_movement,
            'suspicious_process': self._detect_suspicious_process,
            'data_exfiltration': self._detect_data_exfiltration,
        }
    
    def correlate(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Correlate events and add threat indicators
        """
        # Sort events by timestamp
        sorted_events = sorted(events, key=lambda x: x.get('timestamp', datetime.min))
        
        # Add correlation IDs and threat scores
        for event in sorted_events:
            event['correlation_id'] = None
            event['threat_score'] = 0
            event['threat_indicators'] = []
        
        # Run correlation rules
        for rule_name, rule_func in self.correlation_rules.items():
            rule_func(sorted_events)
        
        return sorted_events
    
    def _detect_brute_force(self, events: List[Dict[str, Any]]):
        """Detect brute force login attempts"""
        failed_logins = defaultdict(list)
        
        for event in events:
            # Windows Event ID 4625 = Failed login
            if event.get('source') == 'windows_evtx' and event.get('event_id') == '4625':
                target_user = event.get('parsed_data', {}).get('TargetUserName', 'Unknown')
                failed_logins[target_user].append(event)
            
            # SSH failed logins in syslog
            elif event.get('source') == 'syslog':
                message = event.get('message', '').lower()
                if 'failed password' in message or 'authentication failure' in message:
                    # Extract username if possible
                    import re
                    user_match = re.search(r'user[=\s]+(\S+)', message)
                    user = user_match.group(1) if user_match else 'Unknown'
                    failed_logins[user].append(event)
        
        # Mark events with 5+ failed logins in 5 minutes as brute force
        for user, user_events in failed_logins.items():
            if len(user_events) >= 5:
                time_window = timedelta(minutes=5)
                for i, event in enumerate(user_events):
                    # Count events within time window
                    window_events = [
                        e for e in user_events[i:i+5]
                        if e['timestamp'] - event['timestamp'] <= time_window
                    ]
                    
                    if len(window_events) >= 5:
                        correlation_id = f"brute_force_{user}_{event['timestamp'].strftime('%Y%m%d%H%M')}"
                        for e in window_events:
                            e['correlation_id'] = correlation_id
                            e['threat_score'] += 70
                            e['threat_indicators'].append('Brute Force Attack')
    
    def _detect_privilege_escalation(self, events: List[Dict[str, Any]]):
        """Detect privilege escalation attempts"""
        for event in events:
            # Windows Event ID 4672 = Special privileges assigned
            if event.get('source') == 'windows_evtx' and event.get('event_id') == '4672':
                event['threat_score'] += 40
                event['threat_indicators'].append('Privilege Escalation')
            
            # Linux sudo commands
            elif event.get('source') == 'syslog':
                message = event.get('message', '').lower()
                if 'sudo' in message or 'su:' in message:
                    event['threat_score'] += 30
                    event['threat_indicators'].append('Elevated Privileges')
    
    def _detect_lateral_movement(self, events: List[Dict[str, Any]]):
        """Detect lateral movement across network"""
        logon_events = defaultdict(lambda: defaultdict(list))
        
        for event in events:
            # Windows Event ID 4624 = Successful logon
            if event.get('source') == 'windows_evtx' and event.get('event_id') == '4624':
                logon_type = event.get('parsed_data', {}).get('LogonType')
                # Type 3 = Network logon
                if logon_type == '3':
                    user = event.get('parsed_data', {}).get('TargetUserName', 'Unknown')
                    computer = event.get('computer', 'Unknown')
                    logon_events[user][computer].append(event)
        
        # Flag users logging into multiple systems
        for user, computers in logon_events.items():
            if len(computers) >= 3:
                for computer, computer_events in computers.items():
                    for event in computer_events:
                        event['threat_score'] += 50
                        event['threat_indicators'].append('Lateral Movement')
                        event['correlation_id'] = f"lateral_movement_{user}"
    
    def _detect_suspicious_process(self, events: List[Dict[str, Any]]):
        """Detect suspicious process execution"""
        suspicious_processes = [
            'powershell', 'cmd.exe', 'wscript', 'cscript', 
            'psexec', 'mimikatz', 'nc.exe', 'netcat'
        ]
        
        for event in events:
            # Windows Event ID 4688 = Process creation
            if event.get('source') == 'windows_evtx' and event.get('event_id') == '4688':
                process_name = event.get('parsed_data', {}).get('NewProcessName', '').lower()
                
                for sus_proc in suspicious_processes:
                    if sus_proc in process_name:
                        event['threat_score'] += 60
                        event['threat_indicators'].append(f'Suspicious Process: {sus_proc}')
                        break
    
    def _detect_data_exfiltration(self, events: List[Dict[str, Any]]):
        """Detect potential data exfiltration"""
        large_transfers = []
        
        for event in events:
            if event.get('source') == 'apache':
                try:
                    size = int(event.get('size', 0))
                    # Flag transfers > 10MB
                    if size > 10_000_000:
                        event['threat_score'] += 40
                        event['threat_indicators'].append('Large Data Transfer')
                        large_transfers.append(event)
                except:
                    pass
        
        # Check for multiple large transfers from same IP
        ip_transfers = defaultdict(list)
        for event in large_transfers:
            ip = event.get('ip')
            if ip:
                ip_transfers[ip].append(event)
        
        for ip, ip_events in ip_transfers.items():
            if len(ip_events) >= 3:
                correlation_id = f"data_exfil_{ip}"
                for event in ip_events:
                    event['correlation_id'] = correlation_id
                    event['threat_score'] += 30
                    event['threat_indicators'].append('Possible Data Exfiltration')
