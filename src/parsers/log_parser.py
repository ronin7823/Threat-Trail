"""
Log Parser Module
Handles parsing of various log formats (EVTX, Syslog, Apache, etc.)
"""

import os
import re
import json
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
import xml.etree.ElementTree as ET
from tqdm import tqdm

try:
    import Evtx.Evtx as evtx
    EVTX_AVAILABLE = True
except ImportError:
    EVTX_AVAILABLE = False


class LogParser:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.events = []
        
    def parse(self, input_path: str, log_type: str = 'auto') -> List[Dict[str, Any]]:
        """
        Parse log files from input path
        """
        path = Path(input_path)
        
        if path.is_file():
            return self._parse_file(path, log_type)
        elif path.is_dir():
            return self._parse_directory(path, log_type)
        else:
            raise ValueError(f"Invalid input path: {input_path}")
    
    def _parse_directory(self, directory: Path, log_type: str) -> List[Dict[str, Any]]:
        """Parse all log files in directory"""
        all_events = []
        log_files = list(directory.rglob('*'))
        
        for file_path in tqdm(log_files, desc="Parsing files"):
            if file_path.is_file():
                try:
                    events = self._parse_file(file_path, log_type)
                    all_events.extend(events)
                except Exception as e:
                    if self.verbose:
                        print(f"Error parsing {file_path}: {e}")
        
        return sorted(all_events, key=lambda x: x.get('timestamp', datetime.min))
    
    def _parse_file(self, file_path: Path, log_type: str) -> List[Dict[str, Any]]:
        """Parse single log file"""
        if log_type == 'auto':
            log_type = self._detect_log_type(file_path)
        
        if log_type == 'evtx':
            return self._parse_evtx(file_path)
        elif log_type == 'syslog':
            return self._parse_syslog(file_path)
        elif log_type == 'apache':
            return self._parse_apache(file_path)
        else:
            return self._parse_generic(file_path)
    
    def _detect_log_type(self, file_path: Path) -> str:
        """Auto-detect log file type"""
        suffix = file_path.suffix.lower()
        
        if suffix == '.evtx':
            return 'evtx'
        elif suffix in ['.log', '.txt']:
            # Try to detect by content
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    first_lines = f.read(1000)
                    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*GET|POST', first_lines):
                        return 'apache'
                    elif re.search(r'<\d+>|syslog|kernel', first_lines, re.IGNORECASE):
                        return 'syslog'
            except:
                pass
        
        return 'generic'
    
    def _parse_evtx(self, file_path: Path) -> List[Dict[str, Any]]:
        """Parse Windows EVTX files"""
        if not EVTX_AVAILABLE:
            print("Warning: python-evtx not installed. Skipping EVTX parsing.")
            return []
        
        events = []
        try:
            with evtx.Evtx(str(file_path)) as log:
                for record in log.records():
                    try:
                        event = self._parse_evtx_record(record)
                        events.append(event)
                    except Exception as e:
                        if self.verbose:
                            print(f"Error parsing EVTX record: {e}")
        except Exception as e:
            if self.verbose:
                print(f"Error opening EVTX file {file_path}: {e}")
        
        return events
    
    def _parse_evtx_record(self, record) -> Dict[str, Any]:
        """Parse individual EVTX record"""
        xml_str = record.xml()
        root = ET.fromstring(xml_str)
        
        # Extract namespace
        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        # Extract system info
        system = root.find('ns:System', ns)
        event_id = system.find('ns:EventID', ns).text if system.find('ns:EventID', ns) is not None else 'Unknown'
        
        time_created = system.find('ns:TimeCreated', ns)
        timestamp_str = time_created.get('SystemTime') if time_created is not None else None
        timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00')) if timestamp_str else datetime.now()
        
        computer = system.find('ns:Computer', ns)
        computer_name = computer.text if computer is not None else 'Unknown'
        
        # Extract event data
        event_data = {}
        event_data_elem = root.find('ns:EventData', ns)
        if event_data_elem is not None:
            for data in event_data_elem.findall('ns:Data', ns):
                name = data.get('Name', 'Unknown')
                event_data[name] = data.text
        
        return {
            'timestamp': timestamp,
            'source': 'windows_evtx',
            'event_id': event_id,
            'computer': computer_name,
            'raw_data': xml_str,
            'parsed_data': event_data,
            'log_file': str(file_path)
        }
    
    def _parse_syslog(self, file_path: Path) -> List[Dict[str, Any]]:
        """Parse syslog format"""
        events = []
        syslog_pattern = re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<hostname>\S+)\s+'
            r'(?P<process>\S+?)(\[(?P<pid>\d+)\])?\s*:\s*'
            r'(?P<message>.*)'
        )
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    match = syslog_pattern.match(line)
                    if match:
                        data = match.groupdict()
                        try:
                            timestamp = datetime.strptime(
                                data['timestamp'], 
                                '%b %d %H:%M:%S'
                            ).replace(year=datetime.now().year)
                        except:
                            timestamp = datetime.now()
                        
                        events.append({
                            'timestamp': timestamp,
                            'source': 'syslog',
                            'hostname': data.get('hostname', 'Unknown'),
                            'process': data.get('process', 'Unknown'),
                            'pid': data.get('pid'),
                            'message': data.get('message', ''),
                            'raw_data': line,
                            'log_file': str(file_path)
                        })
        except Exception as e:
            if self.verbose:
                print(f"Error parsing syslog {file_path}: {e}")
        
        return events
    
    def _parse_apache(self, file_path: Path) -> List[Dict[str, Any]]:
        """Parse Apache/Nginx access logs"""
        events = []
        # Combined log format
        apache_pattern = re.compile(
            r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
            r'(?P<ident>\S+)\s+'
            r'(?P<user>\S+)\s+'
            r'\[(?P<timestamp>[^\]]+)\]\s+'
            r'"(?P<request>[^"]*)"\s+'
            r'(?P<status>\d+)\s+'
            r'(?P<size>\S+)\s*'
            r'"?(?P<referer>[^"]*)"?\s*'
            r'"?(?P<user_agent>[^"]*)"?'
        )
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    match = apache_pattern.match(line)
                    if match:
                        data = match.groupdict()
                        try:
                            timestamp = datetime.strptime(
                                data['timestamp'],
                                '%d/%b/%Y:%H:%M:%S %z'
                            )
                        except:
                            timestamp = datetime.now()
                        
                        events.append({
                            'timestamp': timestamp,
                            'source': 'apache',
                            'ip': data.get('ip'),
                            'request': data.get('request'),
                            'status': data.get('status'),
                            'user_agent': data.get('user_agent'),
                            'raw_data': line,
                            'log_file': str(file_path)
                        })
        except Exception as e:
            if self.verbose:
                print(f"Error parsing Apache log {file_path}: {e}")
        
        return events
    
    def _parse_generic(self, file_path: Path) -> List[Dict[str, Any]]:
        """Parse generic text logs"""
        events = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Try to extract timestamp
                    timestamp = self._extract_timestamp(line)
                    
                    events.append({
                        'timestamp': timestamp,
                        'source': 'generic',
                        'message': line,
                        'raw_data': line,
                        'log_file': str(file_path),
                        'line_number': line_num
                    })
        except Exception as e:
            if self.verbose:
                print(f"Error parsing generic log {file_path}: {e}")
        
        return events
    
    def _extract_timestamp(self, line: str) -> datetime:
        """Try to extract timestamp from log line"""
        # Common timestamp patterns
        patterns = [
            r'\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}',  # ISO format
            r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}',      # Apache format
            r'\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}',      # Syslog format
        ]
        
        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                try:
                    ts_str = match.group()
                    # Try different parsing formats
                    for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', 
                               '%d/%b/%Y:%H:%M:%S', '%b %d %H:%M:%S']:
                        try:
                            return datetime.strptime(ts_str, fmt)
                        except:
                            continue
                except:
                    pass
        
        return datetime.now()
