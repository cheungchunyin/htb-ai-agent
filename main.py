#!/usr/bin/env python3
"""
HTB-AI-Agent - AI-Powered Penetration Testing Agent
Uses Qwen LLM for intelligent decision making and automated exploitation
"""

import argparse
import os
import sys
from datetime import datetime

from core.agent import HTBAgent
from core.scanner import Scanner
from core.enumerator import Enumerator
from core.exploiter import Exploiter
from core.reporter import Reporter
from utils.install import check_and_install_tools


def main():
    parser = argparse.ArgumentParser(
        description='HTB-AI-Agent: AI-Powered Hack The Box Penetration Testing Agent',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with AI agent (requires Qwen API key)
  python main.py 10.10.10.10 --api-key YOUR_QWEN_API_KEY

  # Run in classic mode (without AI)
  python main.py 10.10.10.10 --classic

  # Run with specific port range
  python main.py 10.10.10.10 --api-key YOUR_KEY --ports 21,22,80,443,445

  # Interactive mode
  python main.py 10.10.10.10 --api-key YOUR_KEY --interactive

  # Install required tools
  python main.py --install
        """
    )
    
    parser.add_argument('target_ip', nargs='?', help='Target IP address (e.g., 10.10.10.10)')
    parser.add_argument('--api-key', '-k', 
                        help='Qwen LLM API Key (required for AI mode)')
    parser.add_argument('--api-url', 
                        default='https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation',
                        help='Qwen API URL (default: Alibaba DashScope)')
    parser.add_argument('--model', '-m',
                        default='qwen-plus',
                        choices=['qwen-turbo', 'qwen-plus', 'qwen-max', 'qwen-max-longcontext'],
                        help='Qwen model to use (default: qwen-plus)')
    parser.add_argument('--ports', '-p', 
                        default='1-65535', 
                        help='Port range to scan (default: 1-65535)')
    parser.add_argument('--output', '-o', 
                        default='report', 
                        help='Output report filename base (default: report)')
    parser.add_argument('--classic', '-c', 
                        action='store_true', 
                        help='Use classic mode without AI assistance')
    parser.add_argument('--interactive', '-i', 
                        action='store_true', 
                        help='Enable interactive mode for Q&A during assessment')
    parser.add_argument('--install', 
                        action='store_true', 
                        help='Install required tools')
    parser.add_argument('--verbose', '-v', 
                        action='store_true', 
                        help='Verbose output')
    parser.add_argument('--fast', 
                        action='store_true', 
                        help='Fast scan mode (top 1000 ports only)')
    
    args = parser.parse_args()
    
    # Check and install tools if requested
    if args.install:
        print("[*] Installing required tools...")
        check_and_install_tools()
        return
    
    # Validate target IP
    if not args.target_ip:
        parser.print_help()
        print("\n[!] Error: Target IP address is required")
        sys.exit(1)
    
    # Validate API key for AI mode
    if not args.classic and not args.api_key:
        print("[!] Warning: No API key provided. Use --classic for non-AI mode or --api-key for AI mode.")
        print("    Getting API key: Visit https://dashscope.console.aliyun.com/ to obtain your API key")
        print("\n    Falling back to classic mode...")
        args.classic = True
    
    print("=" * 70)
    print("  HTB-AI-Agent - AI-Powered Penetration Testing")
    print("=" * 70)
    print(f"\n  Target: {args.target_ip}")
    print(f"  Mode: {'Classic (No AI)' if args.classic else 'AI-Powered with Qwen LLM'}")
    if not args.classic:
        print(f"  Model: {args.model}")
    print(f"  Port Range: {args.ports}")
    print(f"  Output: {args.output}.md")
    print()
    
    # Initialize reporter
    reporter = Reporter(args.target_ip)
    start_time = datetime.now()
    reporter.add_step("START", f"Assessment started at {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    reporter.add_step("TARGET", f"Target IP: {args.target_ip}")
    reporter.add_step("MODE", "AI-Powered" if not args.classic else "Classic")
    
    try:
        if args.classic:
            # Classic mode - use original scanner/enumerator/exploiter
            run_classic_mode(args, reporter)
        else:
            # AI mode - use the AI agent
            run_ai_mode(args, reporter)
            
    except KeyboardInterrupt:
        print("\n[!] Assessment interrupted by user")
        reporter.add_step("INTERRUPT", "Assessment interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        reporter.add_step("ERROR", str(e))
        if args.verbose:
            import traceback
            traceback.print_exc()
    
    # Generate final report
    end_time = datetime.now()
    duration = end_time - start_time
    reporter.add_step("END", f"Assessment completed at {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
    reporter.add_step("DURATION", f"Total duration: {duration}")
    
    reporter.save_report(f"{args.output}.md")
    print(f"\n[*] Report saved to {args.output}.md")


def run_classic_mode(args, reporter: Reporter):
    """Run classic penetration testing without AI"""
    print("\n" + "=" * 60)
    print("CLASSIC MODE - Traditional Automated Scanning")
    print("=" * 60)
    
    # Initialize components
    scanner = Scanner(args.target_ip, args.ports, args.verbose)
    enumerator = Enumerator(args.target_ip, args.verbose)
    exploiter = Exploiter(args.target_ip, args.verbose)
    
    try:
        # Phase 1: Port Scanning
        print("\n[+] Phase 1: Port Scanning")
        reporter.add_step("PHASE_1", "Port Scanning")
        open_ports = scanner.scan_ports()
        reporter.add_step("SCAN_RESULT", f"Open ports found: {open_ports}")
        
        if not open_ports:
            print("[-] No open ports found. Exiting.")
            reporter.add_step("ERROR", "No open ports found")
            return
        
        # Phase 2: Service Enumeration
        print("\n[+] Phase 2: Service Enumeration")
        reporter.add_step("PHASE_2", "Service Enumeration")
        services = scanner.enumerate_services()
        for port, service in services.items():
            reporter.add_step("SERVICE", f"Port {port}: {service}")
        
        # Phase 3: Deep Enumeration
        print("\n[+] Phase 3: Deep Enumeration")
        reporter.add_step("PHASE_3", "Deep Enumeration")
        enum_results = enumerator.run_enumeration(services)
        for result in enum_results:
            reporter.add_step("ENUM", result)
        
        # Phase 4: Exploitation
        print("\n[+] Phase 4: Exploitation")
        reporter.add_step("PHASE_4", "Exploitation")
        
        # Try to get user shell
        user_flag = exploiter.get_user_shell(enum_results)
        if user_flag:
            reporter.add_step("USER_FLAG", f"User flag obtained: {user_flag}")
            reporter.set_flag('user', user_flag)
            print(f"[+] User flag: {user_flag}")
        else:
            reporter.add_step("USER_FLAG", "User flag not obtained")
            print("[-] Could not obtain user flag")
        
        # Try to get root shell
        root_flag = exploiter.get_root_shell(enum_results)
        if root_flag:
            reporter.add_step("ROOT_FLAG", f"Root flag obtained: {root_flag}")
            reporter.set_flag('root', root_flag)
            print(f"[+] Root flag: {root_flag}")
        else:
            reporter.add_step("ROOT_FLAG", "Root flag not obtained")
            print("[-] Could not obtain root flag")
            
    finally:
        # Update reporter with exploiter results
        if exploiter.user_flag:
            reporter.set_flag('user', exploiter.user_flag)
        if exploiter.root_flag:
            reporter.set_flag('root', exploiter.root_flag)


def run_ai_mode(args, reporter: Reporter):
    """Run AI-powered penetration testing with Qwen LLM"""
    print("\n" + "=" * 60)
    print("AI MODE - Qwen LLM Powered Assessment")
    print("=" * 60)
    
    # Initialize AI agent
    agent = HTBAgent(
        target_ip=args.target_ip,
        qwen_api_key=args.api_key,
        verbose=args.verbose,
        auto_execute=True
    )
    
    print(f"\n[*] AI Agent initialized with Qwen model: {args.model}")
    print("[*] Starting automated assessment...\n")
    
    # Run the assessment
    try:
        result = agent.run_assessment()
        
        # Update reporter with final results
        if result.get('user_flag'):
            reporter.set_flag('user', result['user_flag'])
        if result.get('root_flag'):
            reporter.set_flag('root', result['root_flag'])
        
        # Print summary
        print("\n" + "=" * 60)
        print("ASSESSMENT SUMMARY")
        print("=" * 60)
        print(f"Target: {result.get('target')}")
        print(f"Open Ports: {result.get('open_ports')}")
        print(f"Services Found: {len(result.get('services', {}))}")
        print(f"Vulnerabilities: {len(result.get('vulnerabilities', []))}")
        print(f"User Access: {'Yes' if result.get('user_access') else 'No'}")
        print(f"Root Access: {'Yes' if result.get('root_access') else 'No'}")
        
        if result.get('user_flag'):
            print(f"\n[+] USER FLAG: {result['user_flag']}")
        if result.get('root_flag'):
            print(f"[+] ROOT FLAG: {result['root_flag']}")
        
        # Interactive mode
        if args.interactive:
            print("\n" + "=" * 60)
            print("INTERACTIVE MODE - Ask questions about the assessment")
            print("=" * 60)
            print("Type 'quit' or 'exit' to end the session\n")
            
            while True:
                try:
                    user_input = input("[You> ] ").strip()
                    if user_input.lower() in ['quit', 'exit', 'q']:
                        break
                    if user_input:
                        response = agent.interact(user_input)
                        print(f"\n[AI> ] {response}\n")
                except EOFError:
                    break
                except KeyboardInterrupt:
                    print("\n")
                    break
                    
    except Exception as e:
        print(f"\n[!] AI Agent error: {e}")
        reporter.add_step("AI_ERROR", str(e))
        
        # Fallback to classic mode
        print("\n[*] Falling back to classic mode...")
        run_classic_mode(args, reporter)


if __name__ == '__main__':
    main()