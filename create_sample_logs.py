#!/usr/bin/env python3
"""
Create sample log files for testing ThreatTrail
"""

import os
from datetime import datetime, timedelta

def create_sample_logs():
    # Create sample logs directory
    os.makedirs('sample_logs', exist_ok=True)
    
    # Sample Windows EVTX-like data
    with open('sample_logs/windows_events.log', 'w') as f:
        base_time = datetime.now() - timedelta(hours=2)
        
        # Failed logins (brute force)
        for i in range(10):
            time_str = (base_time + timedelta(minutes=i)).strftime('%Y-%m-%d %H:%M:%S')
            f.write(f"{time_str} - EventID: 4625 - Failed login for user: admin from IP: 192.168.1.100\n")
        
        # Successful login after brute force
        time_str = (base_time + timedelta(minutes=11)).strftime('%Y-%m-%d %H:%M:%S')
        f.write(f"{time_str} - EventID: 4624 - Successful login for user: admin from IP: 192.168.1.100\n")
        
        # Privilege escalation
        time_str = (base_time + timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S')
        f.write(f"{time_str} - EventID: 4672 - Special privileges assigned to admin\n")
        
        # Suspicious process
        time_str = (base_time + timedelta(minutes=20)).strftime('%Y-%m-%d %H:%M:%S')
        f.write(f"{time_str} - EventID: 4688 - New process: C:\\Windows\\System32\\cmd.exe\n")
    
    # Sample Apache logs
    with open('sample_logs/apache_access.log', 'w') as f:
        base_time = datetime.now() - timedelta(hours=1)
        
        # Normal traffic
        for i in range(5):
            time_str = (base_time + timedelta(minutes=i*2)).strftime('%d/%b/%Y:%H:%M:%S %z')
            f.write(f'192.168.1.{i} - - [{time_str}] "GET /index.html HTTP/1.1" 200 5124\n')
        
        # Large data transfer (possible exfiltration)
        time_str = (base_time + timedelta(minutes=15)).strftime('%d/%b/%Y:%H:%M:%S %z')
        f.write(f'192.168.1.100 - - [{time_str}] "GET /downloads/database.zip HTTP/1.1" 200 15000000\n')
    
    print("Sample logs created in 'sample_logs/' directory")

if __name__ == '__main__':
    create_sample_logs()
