#!/usr/bin/env python3
"""
ThreatTrail - Automated Incident Timeline Reconstructor
Main entry point for the tool
"""

import argparse
import sys
import os
from pathlib import Path
from colorama import init, Fore, Style
from datetime import datetime

# Initialize colorama for cross-platform colored output
init()

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / 'src'))

from parsers.log_parser import LogParser
from correlator.event_correlator import EventCorrelator
from visualizer.timeline_generator import TimelineGenerator
from utils.ioc_extractor import IOCExtractor
from utils.report_generator import ReportGenerator


def print_banner():
    banner = f"""
{Fore.CYAN}
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║  ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗      ║
║  ╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝      ║
║     ██║   ███████║██████╔╝█████╗  ███████║   ██║         ║
║     ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║         ║
║     ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║         ║
║     ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝         ║
║                                                            ║
║          Automated Incident Timeline Reconstructor        ║
║                      v1.0.0 - 2025                        ║
╚════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
    """
    print(banner)


def main():
    print_banner()
    
    parser = argparse.ArgumentParser(
        description='ThreatTrail - Automated Incident Timeline Reconstructor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze single log file
  python threattrail.py -i sample_logs/security.evtx -o output/
  
  # Analyze multiple logs with correlation
  python threattrail.py -i logs/*.log -o output/ --correlate
  
  # Generate full report with IOCs
  python threattrail.py -i logs/ -o output/ --report --extract-iocs
        """
    )
    
    parser.add_argument('-i', '--input', required=True, 
                       help='Input log file or directory')
    parser.add_argument('-o', '--output', default='output',
                       help='Output directory (default: output/)')
    parser.add_argument('-t', '--type', choices=['evtx', 'syslog', 'apache', 'auto'],
                       default='auto', help='Log type (default: auto-detect)')
    parser.add_argument('--correlate', action='store_true',
                       help='Enable event correlation')
    parser.add_argument('--extract-iocs', action='store_true',
                       help='Extract Indicators of Compromise')
    parser.add_argument('--report', action='store_true',
                       help='Generate incident report')
    parser.add_argument('--start-time', help='Filter events after this time (YYYY-MM-DD HH:MM:SS)')
    parser.add_argument('--end-time', help='Filter events before this time (YYYY-MM-DD HH:MM:SS)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    
    args = parser.parse_args()
    
    # Create output directory
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"{Fore.GREEN}[+]{Style.RESET_ALL} Starting ThreatTrail analysis...")
    print(f"{Fore.BLUE}[*]{Style.RESET_ALL} Input: {args.input}")
    print(f"{Fore.BLUE}[*]{Style.RESET_ALL} Output: {args.output}\n")
    
    try:
        # Step 1: Parse logs
        print(f"{Fore.YELLOW}[1/5]{Style.RESET_ALL} Parsing log files...")
        log_parser = LogParser(verbose=args.verbose)
        events = log_parser.parse(args.input, log_type=args.type)
        print(f"{Fore.GREEN}[✓]{Style.RESET_ALL} Parsed {len(events)} events\n")
        
        if len(events) == 0:
            print(f"{Fore.RED}[!]{Style.RESET_ALL} No events found. Exiting.")
            return
        
        # Step 2: Correlate events
        correlated_events = events
        if args.correlate:
            print(f"{Fore.YELLOW}[2/5]{Style.RESET_ALL} Correlating events...")
            correlator = EventCorrelator()
            correlated_events = correlator.correlate(events)
            print(f"{Fore.GREEN}[✓]{Style.RESET_ALL} Correlation complete\n")
        else:
            print(f"{Fore.BLUE}[2/5]{Style.RESET_ALL} Skipping correlation (use --correlate to enable)\n")
        
        # Step 3: Extract IOCs
        iocs = None
        if args.extract_iocs:
            print(f"{Fore.YELLOW}[3/5]{Style.RESET_ALL} Extracting IOCs...")
            ioc_extractor = IOCExtractor()
            iocs = ioc_extractor.extract(correlated_events)
            print(f"{Fore.GREEN}[✓]{Style.RESET_ALL} Found {len(iocs.get('ip_addresses', []))} IPs, "
                  f"{len(iocs.get('domains', []))} domains, {len(iocs.get('file_hashes', []))} hashes\n")
        else:
            print(f"{Fore.BLUE}[3/5]{Style.RESET_ALL} Skipping IOC extraction (use --extract-iocs to enable)\n")
        
        # Step 4: Generate timeline
        print(f"{Fore.YELLOW}[4/5]{Style.RESET_ALL} Generating timeline visualization...")
        timeline_gen = TimelineGenerator()
        timeline_path = output_dir / 'timeline.html'
        timeline_gen.generate(correlated_events, str(timeline_path))
        print(f"{Fore.GREEN}[✓]{Style.RESET_ALL} Timeline saved to {timeline_path}\n")
        
        # Step 5: Generate report
        if args.report:
            print(f"{Fore.YELLOW}[5/5]{Style.RESET_ALL} Generating incident report...")
            report_gen = ReportGenerator()
            report_path = output_dir / 'incident_report.md'
            report_gen.generate(correlated_events, iocs, str(report_path))
            print(f"{Fore.GREEN}[✓]{Style.RESET_ALL} Report saved to {report_path}\n")
        else:
            print(f"{Fore.BLUE}[5/5]{Style.RESET_ALL} Skipping report generation (use --report to enable)\n")
        
        # Summary
        print(f"{Fore.GREEN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[✓] Analysis Complete!{Style.RESET_ALL}")
        print(f"{Fore.GREEN}{'='*60}{Style.RESET_ALL}")
        print(f"\n{Fore.CYAN}Output files:{Style.RESET_ALL}")
        print(f"  📊 Timeline: {timeline_path}")
        if args.report:
            print(f"  📄 Report: {report_path}")
        print()
        
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {str(e)}{Style.RESET_ALL}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
