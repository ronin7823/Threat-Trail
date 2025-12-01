"""
IOC Extractor Module
Extracts Indicators of Compromise from parsed events
"""

import re
from typing import List, Dict, Any, Set
from collections import defaultdict


class IOCExtractor:
    def __init__(self):
        # Regex patterns for IOC extraction
        self.patterns = {
            'ipv4': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
            'ipv6': re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'),
            'domain': re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'),
            'url': re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+'),
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
            'md5': re.compile(r'\b[a-fA-F0-9]{32}\b'),
            'sha1': re.compile(r'\b[a-fA-F0-9]{40}\b'),
            'sha256': re.compile(r'\b[a-fA-F0-9]{64}\b'),
            'cve': re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE),
        }
        
        # Private/local IP ranges to exclude
        self.private_ips = [
            re.compile(r'^10\.'),
            re.compile(r'^172\.(1[6-9]|2[0-9]|3[0-1])\.'),
            re.compile(r'^192\.168\.'),
            re.compile(r'^127\.'),
            re.compile(r'^169\.254\.'),
        ]
    
    def extract(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Extract all IOCs from events
        """
        iocs = {
            'ip_addresses': set(),
            'domains': set(),
            'urls': set(),
            'emails': set(),
            'file_hashes': set(),
            'cves': set(),
            'usernames': set(),
            'file_paths': set(),
        }
        
        for event in events:
            # Extract from raw data
            raw_data = str(event.get('raw_data', ''))
            message = str(event.get('message', ''))
            combined_text = f"{raw_data} {message}"
            
            # Extract IPs
            ips = self._extract_ips(combined_text)
            iocs['ip_addresses'].update(ips)
            
            # Extract domains
            domains = self._extract_domains(combined_text)
            iocs['domains'].update(domains)
            
            # Extract URLs
            urls = self.patterns['url'].findall(combined_text)
            iocs['urls'].update(urls)
            
            # Extract emails
            emails = self.patterns['email'].findall(combined_text)
            iocs['emails'].update(emails)
            
            # Extract file hashes
            hashes = self._extract_hashes(combined_text)
            iocs['file_hashes'].update(hashes)
            
            # Extract CVEs
            cves = self.patterns['cve'].findall(combined_text)
            iocs['cves'].update([cve.upper() for cve in cves])
            
            # Extract usernames (from parsed data)
            username = self._extract_username(event)
            if username:
                iocs['usernames'].add(username)
            
            # Extract file paths
            file_paths = self._extract_file_paths(combined_text)
            iocs['file_paths'].update(file_paths)
        
        # Convert sets to sorted lists for JSON serialization
        result = {}
        for key, value_set in iocs.items():
            result[key] = sorted(list(value_set))
        
        # Add statistics
        result['statistics'] = self._calculate_statistics(result, events)
        
        return result
    
    def _extract_ips(self, text: str) -> Set[str]:
        """Extract IP addresses, excluding private IPs"""
        ips = set()
        
        # IPv4
        ipv4_matches = self.patterns['ipv4'].findall(text)
        for ip in ipv4_matches:
            # Validate and exclude private IPs
            if self._is_valid_ip(ip) and not self._is_private_ip(ip):
                ips.add(ip)
        
        # IPv6
        ipv6_matches = self.patterns['ipv6'].findall(text)
        ips.update(ipv6_matches)
        
        return ips
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IPv4 address"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range"""
        return any(pattern.match(ip) for pattern in self.private_ips)
    
    def _extract_domains(self, text: str) -> Set[str]:
        """Extract domain names"""
        domains = set()
        matches = self.patterns['domain'].findall(text)
        
        for domain in matches:
            domain = domain.lower().strip('.')
            # Filter out common false positives
            if (len(domain) > 3 and 
                not domain.endswith('.local') and
                not domain.endswith('.exe') and
                not domain.endswith('.dll')):
                domains.add(domain)
        
        return domains
    
    def _extract_hashes(self, text: str) -> Set[str]:
        """Extract file hashes (MD5, SHA1, SHA256)"""
        hashes = set()
        
        for hash_type in ['md5', 'sha1', 'sha256']:
            matches = self.patterns[hash_type].findall(text)
            hashes.update([h.lower() for h in matches])
        
        return hashes
    
    def _extract_username(self, event: Dict[str, Any]) -> str:
        """Extract username from event"""
        # Windows events
        if event.get('source') == 'windows_evtx':
            parsed_data = event.get('parsed_data', {})
            for key in ['TargetUserName', 'SubjectUserName', 'UserName']:
                username = parsed_data.get(key)
                if username and username not in ['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', '-']:
                    return username
        
        # Syslog
        elif event.get('source') == 'syslog':
            message = event.get('message', '')
            user_match = re.search(r'user[=:\s]+([a-zA-Z0-9_-]+)', message)
            if user_match:
                return user_match.group(1)
        
        return None
    
    def _extract_file_paths(self, text: str) -> Set[str]:
        """Extract file paths"""
        file_paths = set()
        
        # Windows paths
        windows_pattern = r'[A-Za-z]:\\(?:[^\s<>"|?*]+\\)*[^\s<>"|?*]+'
        windows_paths = re.findall(windows_pattern, text)
        file_paths.update(windows_paths)
        
        # Unix paths
        unix_pattern = r'/(?:[^\s<>"|]+/)*[^\s<>"|]+'
        unix_paths = re.findall(unix_pattern, text)
        # Filter out common false positives
        unix_paths = [p for p in unix_paths if len(p) > 5 and not p.startswith('/dev/')]
        file_paths.update(unix_paths)
        
        return file_paths
    
    def _calculate_statistics(self, iocs: Dict, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate IOC statistics"""
        stats = {
            'total_events': len(events),
            'total_iocs': sum(len(v) for k, v in iocs.items() if isinstance(v, list)),
            'high_threat_events': len([e for e in events if e.get('threat_score', 0) >= 70]),
            'medium_threat_events': len([e for e in events if 40 <= e.get('threat_score', 0) < 70]),
            'low_threat_events': len([e for e in events if 0 < e.get('threat_score', 0) < 40]),
        }
        
        # Top threat indicators
        threat_indicators = defaultdict(int)
        for event in events:
            for indicator in event.get('threat_indicators', []):
                threat_indicators[indicator] += 1
        
        stats['top_threats'] = sorted(
            threat_indicators.items(), 
            key=lambda x: x[1], 
            reverse=True
        )[:10]
        
        return stats
