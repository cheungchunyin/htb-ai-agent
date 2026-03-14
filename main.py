#!/usr/bin/env python3
"""
Hack The Box AI Agent
Automated penetration testing tool for HTB machines
"""

import argparse
import os
import sys
from datetime import datetime
from core.scanner import Scanner
from core.enumerator import Enumerator
from core.exploiter import Exploiter
from core.reporter import Reporter
from utils.install import check_and_install_tools


def main():
    parser = argparse.ArgumentParser(description='Hack The Box AI Agent')
    parser.add_argument('target_ip', help='Target IP address')
    parser.add_argument('--ports', default='1-65535', help='Port range to scan (default: 1-65535)')
    parser.add_argument('--output', default='report', help='Output report filename base')
    parser.add_argument('--install', action='store_true', help='Install required tools')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Check and install tools if requested
    if args.install:
        print("[*] Installing required tools...")
        check_and_install_tools()
        return
    
    # Initialize components
    scanner = Scanner(args.target_ip, args.ports, args.verbose)
    enumerator = Enumerator(args.target_ip, args.verbose)
    exploiter = Exploiter(args.target_ip, args.verbose)
    reporter = Reporter(args.target_ip)
    
    # Start timestamp
    start_time = datetime.now()
    reporter.add_step("START", f"Beginning HTB assessment at {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    reporter.add_step("TARGET", f"Target IP: {args.target_ip}")
    
    try:
        # Phase 1: Port Scanning
        print("\n[+] Phase 1: Port Scanning")
        reporter.add_step("PHASE 1", "Port Scanning")
        open_ports = scanner.scan_ports()
        reporter.add_step("SCAN_RESULT", f"Open ports found: {open_ports}")
        
        if not open_ports:
            print("[-] No open ports found. Exiting.")
            reporter.add_step("ERROR", "No open ports found")
            reporter.save_report(f"{args.output}.md")
            return
        
        # Phase 2: Service Enumeration
        print("\n[+] Phase 2: Service Enumeration")
        reporter.add_step("PHASE 2", "Service Enumeration")
        services = scanner.enumerate_services()
        for port, service in services.items():
            reporter.add_step("SERVICE", f"Port {port}: {service}")
        
        # Phase 3: Deep Enumeration
        print("\n[+] Phase 3: Deep Enumeration")
        reporter.add_step("PHASE 3", "Deep Enumeration")
        enum_results = enumerator.run_enumeration(services)
        for result in enum_results:
            reporter.add_step("ENUM", result)
        
        # Phase 4: Exploitation
        print("\n[+] Phase 4: Exploitation")
        reporter.add_step("PHASE 4", "Exploitation")
        
        # Try to get user shell
        user_flag = exploiter.get_user_shell(enum_results)
        if user_flag:
            reporter.add_step("USER_FLAG", f"User flag obtained: {user_flag}")
            print(f"[+] User flag: {user_flag}")
        else:
            reporter.add_step("USER_FLAG", "User flag not obtained")
            print("[-] Could not obtain user flag")
        
        # Try to get root shell
        root_flag = exploiter.get_root_shell(enum_results)
        if root_flag:
            reporter.add_step("ROOT_FLAG", f"Root flag obtained: {root_flag}")
            print(f"[+] Root flag: {root_flag}")
        else:
            reporter.add_step("ROOT_FLAG", "Root flag not obtained")
            print("[-] Could not obtain root flag")
        
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        reporter.add_step("INTERRUPT", "Assessment interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        reporter.add_step("ERROR", str(e))
    
    finally:
        # Generate report
        end_time = datetime.now()
        duration = end_time - start_time
        reporter.add_step("END", f"Assessment completed at {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        reporter.add_step("DURATION", f"Total duration: {duration}")
        
        reporter.save_report(f"{args.output}.md")
        print(f"\n[*] Report saved to {args.output}.md")


if __name__ == '__main__':
    main()