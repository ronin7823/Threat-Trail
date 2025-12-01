#!/usr/bin/env python3
"""
Generate sample log files for testing ThreatTrail
"""

import os
from datetime import datetime, timedelta
import random

def create_sample_directory():
    """Create sample_logs directory"""
    os.makedirs('sample_logs', exist_ok=True)

def generate_syslog_sample():
    """Generate sample syslog with simulated attack"""
    output_path = 'sample_logs/auth.log'
    
    base_time = datetime.now() - timedelta(hours=2)
    
    logs = []
    
    # Normal activity
    for i in range(20):
        timestamp = base_time + timedelta(minutes=i*2)
        logs.append(
            f"{timestamp.strftime('%b %d %H:%M:%S')} server01 sshd[{random.randint(1000,9999)}]: Accepted publickey for admin from 192.168.1.100 port {random.randint(50000,60000)} ssh2"
        )
    
    # Simulated brute force attack
    attack_start = base_time + timedelta(minutes=45)
    attacker_ip = "203.0.113.42"
    
    for i in range(15):
        timestamp = attack_start + timedelta(seconds=i*10)
        logs.append(
            f"{timestamp.strftime('%b %d %H:%M:%S')} server01 sshd[{random.randint(1000,9999)}]: Failed password for root from {attacker_ip} port {random.randint(40000,50000)} ssh2"
        )
    
    # Successful breach
    breach_time = attack_start + timedelta(minutes=3)
    logs.append(
        f"{breach_time.strftime('%b %d %H:%M:%S')} server01 sshd[{random.randint(1000,9999)}]: Accepted password for root from {attacker_ip} port 45678 ssh2"
    )
    
    # Privilege escalation
    priv_time = breach_time + timedelta(minutes=1)
    logs.append(
        f"{priv_time.strftime('%b %d %H:%M:%S')} server01 sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash"
    )
    
    # More normal activity
    for i in range(10):
        timestamp = breach_time + timedelta(minutes=i*3)
        logs.append(
            f"{timestamp.strftime('%b %d %H:%M:%S')} server01 sshd[{random.randint(1000,9999)}]: Accepted publickey for developer from 192.168.1.50 port {random.randint(50000,60000)} ssh2"
        )
    
    with open(output_path, 'w') as f:
        f.write('\n'.join(logs))
    
    print(f"✓ Generated {output_path}")

def generate_apache_sample():
    """Generate sample Apache access log"""
    output_path = 'sample_logs/access.log'
    
    base_time = datetime.now() - timedelta(hours=1)
    
    logs = []
    normal_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
    attacker_ip = "198.51.100.50"
    
    # Normal traffic
    for i in range(50):
        timestamp = base_time + timedelta(minutes=i)
        ip = random.choice(normal_ips)
        status = random.choice([200, 200, 200, 304])
        size = random.randint(1000, 5000)
        logs.append(
            f'{ip} - - [{timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /index.html HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'
        )
    
    # Suspicious scanning activity
    scan_time = base_time + timedelta(minutes=30)
    suspicious_paths = [
        "/admin", "/login.php", "/wp-admin", "/phpmyadmin", 
        "/.env", "/config.php", "/backup.sql", "/admin/login"
    ]
    
    for i, path in enumerate(suspicious_paths):
        timestamp = scan_time + timedelta(seconds=i*5)
        logs.append(
            f'{attacker_ip} - - [{timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" 404 512 "-" "Mozilla/5.0"'
        )
    
    # Large data exfiltration
    exfil_time = scan_time + timedelta(minutes=5)
    for i in range(5):
        timestamp = exfil_time + timedelta(minutes=i)
        size = random.randint(15000000, 25000000)  # 15-25 MB
        logs.append(
            f'{attacker_ip} - - [{timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /data/export.zip HTTP/1.1" 200 {size} "-" "curl/7.68.0"'
        )
    
    with open(output_path, 'w') as f:
        f.write('\n'.join(logs))
    
    print(f"✓ Generated {output_path}")

def generate_generic_sample():
    """Generate generic application log"""
    output_path = 'sample_logs/application.log'
    
    base_time = datetime.now() - timedelta(hours=3)
    
    logs = []
    
    # Normal logs
    for i in range(30):
        timestamp = base_time + timedelta(minutes=i*3)
        logs.append(f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} [INFO] Application started successfully")
        logs.append(f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} [INFO] User authentication successful for user: alice")
    
    # Suspicious activity
    attack_time = base_time + timedelta(hours=1)
    
    logs.append(f"{attack_time.strftime('%Y-%m-%d %H:%M:%S')} [WARNING] Multiple failed login attempts from IP: 203.0.113.42")
    logs.append(f"{attack_time.strftime('%Y-%m-%d %H:%M:%S')} [ERROR] SQL injection attempt detected: SELECT * FROM users WHERE id='1' OR '1'='1'")
    logs.append(f"{attack_time.strftime('%Y-%m-%d %H:%M:%S')} [CRITICAL] Unauthorized access to admin panel from IP: 203.0.113.42")
    logs.append(f"{attack_time.strftime('%Y-%m-%d %H:%M:%S')} [ALERT] Possible malware detected: MD5 hash 5d41402abc4b2a76b9719d911017c592")
    logs.append(f"{attack_time.strftime('%Y-%m-%d %H:%M:%S')} [WARNING] Connecting to suspicious domain: malicious-site.example.com")
    
    with open(output_path, 'w') as f:
        f.write('\n'.join(logs))
    
    print(f"✓ Generated {output_path}")

def main():
    print("Generating sample log files...\n")
    
    create_sample_directory()
    generate_syslog_sample()
    generate_apache_sample()
    generate_generic_sample()
    
    print("\n✓ Sample logs generated successfully in ./sample_logs/")
    print("\nYou can now test ThreatTrail with:")
    print("  python threattrail.py -i sample_logs/ -o output/ --correlate --extract-iocs --report")

if __name__ == '__main__':
    main()
