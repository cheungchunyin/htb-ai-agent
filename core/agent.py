#!/usr/bin/env python3
"""
AI Agent Module
Main orchestration engine for HTB-AI-Agent
Combines LLM reasoning with tool execution for automated penetration testing
"""

import json
import re
import time
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime
from enum import Enum

from core.llm import QwenLLM
from core.tool_executor import ToolExecutor
from core.researcher import WebResearcher
from core.scanner import Scanner
from core.enumerator import Enumerator
from core.exploiter import Exploiter
from core.reporter import Reporter


class AgentState(Enum):
    """Agent state machine states"""
    IDLE = "idle"
    SCANNING = "scanning"
    ENUMERATING = "enumerating"
    RESEARCHING = "researching"
    PLANNING = "planning"
    EXPLOITING = "exploiting"
    PRIVILEGE_ESCALATING = "privilege_escalating"
    REPORTING = "reporting"
    COMPLETE = "complete"
    ERROR = "error"


class HTBAgent:
    """
    HTB-AI-Agent: AI-powered penetration testing agent
    Uses Qwen LLM for reasoning and decision making
    """
    
    def __init__(self, target_ip: str, qwen_api_key: str, 
                 verbose: bool = False, auto_execute: bool = True):
        self.target_ip = target_ip
        self.verbose = verbose
        self.auto_execute = auto_execute
        
        # Initialize components
        self.llm = QwenLLM(api_key=qwen_api_key)
        self.executor = ToolExecutor(target_ip, verbose)
        self.researcher = WebResearcher(verbose)
        self.scanner = Scanner(target_ip, verbose=verbose)
        self.enumerator = Enumerator(target_ip, verbose=verbose)
        self.exploiter = Exploiter(target_ip, verbose=verbose)
        self.reporter = Reporter(target_ip)
        
        # State management
        self.state = AgentState.IDLE
        self.knowledge_base = {
            'open_ports': [],
            'services': {},
            'vulnerabilities': [],
            'credentials': [],
            'exploits_tried': [],
            'user_access': False,
            'root_access': False,
            'user_flag': None,
            'root_flag': None,
        }
        self.action_history = []
        self.decision_log = []
        
    def run_assessment(self) -> Dict[str, Any]:
        """
        Run full penetration testing assessment
        """
        start_time = datetime.now()
        self.reporter.add_step("START", f"AI Agent assessment started at {start_time}")
        
        try:
            # Phase 1: Scanning
            self.state = AgentState.SCANNING
            self._run_scanning_phase()
            
            # Phase 2: Enumeration
            self.state = AgentState.ENUMERATING
            self._run_enumeration_phase()
            
            # Phase 3: Research
            self.state = AgentState.RESEARCHING
            self._run_research_phase()
            
            # Phase 4: Exploitation Planning
            self.state = AgentState.PLANNING
            exploitation_plan = self._create_exploitation_plan()
            
            # Phase 5: Exploitation
            self.state = AgentState.EXPLOITING
            self._run_exploitation_phase(exploitation_plan)
            
            # Phase 6: Privilege Escalation
            if self.knowledge_base['user_access']:
                self.state = AgentState.PRIVILEGE_ESCALATING
                self._run_privilege_escalation_phase()
            
            # Phase 7: Reporting
            self.state = AgentState.REPORTING
            self._generate_final_report(start_time)
            
            self.state = AgentState.COMPLETE
            
        except Exception as e:
            self.state = AgentState.ERROR
            self.reporter.add_step("ERROR", f"Assessment failed: {str(e)}")
            raise
        
        return self.get_assessment_summary()
    
    def _run_scanning_phase(self):
        """Phase 1: Port scanning and service detection"""
        print("\n" + "="*60)
        print("PHASE 1: PORT SCANNING")
        print("="*60)
        
        self.reporter.add_step("PHASE_1", "Starting port scanning")
        
        # Ask LLM for scanning strategy
        scan_advice = self.llm.analyze(
            context="Initial reconnaissance",
            data=f"Target IP: {self.target_ip}\nReady for port scanning."
        )
        
        # Perform scan
        open_ports = self.scanner.scan_ports()
        self.knowledge_base['open_ports'] = open_ports
        
        # Service enumeration
        if open_ports:
            services = self.scanner.enumerate_services()
            self.knowledge_base['services'] = services
            
            self.reporter.add_step("SCAN_COMPLETE", 
                                   f"Found {len(open_ports)} open ports: {open_ports}")
            
            # Log to decision history
            self.action_history.append({
                'phase': 'scanning',
                'action': 'port_scan',
                'result': {'open_ports': open_ports, 'services': services}
            })
        else:
            self.reporter.add_step("SCAN_COMPLETE", "No open ports found")
    
    def _run_enumeration_phase(self):
        """Phase 2: Deep service enumeration"""
        print("\n" + "="*60)
        print("PHASE 2: SERVICE ENUMERATION")
        print("="*60)
        
        self.reporter.add_step("PHASE_2", "Starting deep service enumeration")
        
        services = self.knowledge_base['services']
        enum_results = []
        
        # HTTP/HTTPS enumeration
        for port, service in services.items():
            service_lower = service.lower()
            
            if 'http' in service_lower or port in [80, 443, 8080, 8443, 8000]:
                print(f"[*] Enumerating HTTP on port {port}")
                ssl = 'https' in service_lower or port in [443, 8443]
                protocol = 'https' if ssl else 'http'
                url = f"{protocol}://{self.target_ip}:{port}"
                
                # Use tool executor for HTTP enumeration
                headers_result = self.executor.curl_headers(url)
                self.reporter.add_step("HTTP_ENUM", f"Port {port} headers: {headers_result.get('stdout', '')[:200]}")
                
                # Directory brute force
                found_dirs = self.executor.directory_bruteforce(url)
                if found_dirs:
                    self.reporter.add_step("HTTP_DIRS", f"Found directories: {found_dirs}")
                    enum_results.append(f"Directories on port {port}: {found_dirs}")
                
                # Nikto scan
                print(f"[*] Running Nikto on port {port}")
                nikto_result = self.executor.nikto_scan(port, ssl)
                if nikto_result.get('stdout'):
                    enum_results.append(f"Nikto on port {port}: {nikto_result['stdout'][:500]}")
            
            # SMB enumeration
            if 'smb' in service_lower or port in [139, 445]:
                print(f"[*] Enumerating SMB on port {port}")
                smb_result = self.executor.smb_enum_shares()
                if smb_result.get('stdout'):
                    enum_results.append(f"SMB Shares: {smb_result['stdout'][:500]}")
                    self.reporter.add_step("SMB_ENUM", f"SMB shares found")
                
                enum4linux_result = self.executor.enum4linux()
                if enum4linux_result.get('stdout'):
                    enum_results.append(f"Enum4Linux: {enum4linux_result['stdout'][:500]}")
            
            # FTP enumeration
            if 'ftp' in service_lower or port == 21:
                print(f"[*] Enumerating FTP")
                ftp_result = self.executor.ftp_anonymous_check()
                if ftp_result.get('stdout'):
                    enum_results.append(f"FTP: {ftp_result['stdout'][:500]}")
                    self.reporter.add_step("FTP_ENUM", "FTP anonymous access check completed")
            
            # SSH enumeration
            if 'ssh' in service_lower or port == 22:
                print(f"[*] Enumerating SSH")
                ssh_banner = self.executor.ssh_banner()
                if ssh_banner.get('stderr'):
                    # Extract version from banner
                    version_match = re.search(r'OpenSSH_([\d.]+)', ssh_banner['stderr'])
                    if version_match:
                        enum_results.append(f"SSH Version: OpenSSH {version_match.group(1)}")
                        self.reporter.add_step("SSH_ENUM", f"OpenSSH {version_match.group(1)}")
            
            # SNMP enumeration
            if 'snmp' in service_lower or port == 161:
                print(f"[*] Enumerating SNMP")
                for community in ['public', 'private', 'admin']:
                    snmp_result = self.executor.snmp_walk(community)
                    if snmp_result.get('stdout') and 'Timeout' not in snmp_result.get('error', ''):
                        enum_results.append(f"SNMP community '{community}': {snmp_result['stdout'][:500]}")
                        self.reporter.add_step("SNMP_ENUM", f"SNMP community '{community}' works")
                        break
            
            # MySQL enumeration
            if 'mysql' in service_lower or port == 3306:
                print(f"[*] Enumerating MySQL")
                mysql_result = self.executor.mysql_connect()
                if mysql_result.get('success'):
                    enum_results.append("MySQL: Root access without password!")
                    self.reporter.add_step("MYSQL_ENUM", "MySQL root access without password!")
            
            # Redis enumeration
            if 'redis' in service_lower or port == 6379:
                print(f"[*] Enumerating Redis")
                redis_result = self.executor.redis_info()
                if redis_result.get('stdout') and 'redis_version' in redis_result['stdout']:
                    enum_results.append("Redis: Accessible without authentication!")
                    self.reporter.add_step("REDIS_ENUM", "Redis accessible without auth")
        
        # Use existing enumerator module for additional enumeration
        additional_enum = self.enumerator.run_enumeration(services)
        enum_results.extend(additional_enum)
        
        self.reporter.add_step("ENUM_COMPLETE", f"Enumeration completed, {len(enum_results)} findings")
        
        # Ask LLM to analyze enumeration results
        analysis = self.llm.analyze(
            context="Service enumeration complete",
            data="\n".join(enum_results[:50])  # Limit context
        )
        
        self.knowledge_base['enumeration_results'] = enum_results
        self.action_history.append({
            'phase': 'enumeration',
            'action': 'deep_enum',
            'result': enum_results
        })
    
    def _run_research_phase(self):
        """Phase 3: Vulnerability research"""
        print("\n" + "="*60)
        print("PHASE 3: VULNERABILITY RESEARCH")
        print("="*60)
        
        self.reporter.add_step("PHASE_3", "Starting vulnerability research")
        
        services = self.knowledge_base['services']
        research_findings = []
        
        for port, service in services.items():
            # Extract service name and version
            parts = service.split()
            service_name = parts[0] if parts else 'unknown'
            version = ' '.join(parts[1:3]) if len(parts) > 1 else None
            
            if service_name and service_name not in ['Unknown', 'unknown']:
                print(f"[*] Researching vulnerabilities for {service_name} {version or ''}")
                
                # Use LLM to generate research queries
                queries = self.llm.generate_search_queries(
                    f"{service_name} {version or ''} vulnerability exploit"
                )
                
                # Search for vulnerabilities
                vuln_research = self.researcher.research_vulnerability(service_name, version)
                
                if vuln_research['exploit_db'] or vuln_research['cves']:
                    research_findings.append({
                        'service': f"{service_name}:{port}",
                        'exploits': vuln_research['exploit_db'][:5],
                        'cves': vuln_research['cves'][:5],
                        'github': vuln_research['github'][:3]
                    })
                    
                    # Add to knowledge base
                    for exploit in vuln_research['exploit_db'][:3]:
                        self.knowledge_base['vulnerabilities'].append({
                            'service': f"{service_name}:{port}",
                            'type': 'exploit',
                            'title': exploit.get('title', ''),
                            'url': exploit.get('url', '')
                        })
                    
                    for cve in vuln_research['cves'][:3]:
                        self.knowledge_base['vulnerabilities'].append({
                            'service': f"{service_name}:{port}",
                            'type': 'cve',
                            'id': cve.get('cve_id', ''),
                            'url': cve.get('url', '')
                        })
        
        self.knowledge_base['research_findings'] = research_findings
        
        # Ask LLM to prioritize vulnerabilities
        vuln_summary = json.dumps(research_findings, indent=2)[:2000]
        prioritization = self.llm.analyze(
            context="Vulnerability research complete",
            data=f"Research findings:\n{vuln_summary}"
        )
        
        self.reporter.add_step("RESEARCH_COMPLETE", 
                               f"Found {len(self.knowledge_base['vulnerabilities'])} potential vulnerabilities")
        
        self.action_history.append({
            'phase': 'research',
            'action': 'vuln_research',
            'result': research_findings
        })
    
    def _create_exploitation_plan(self) -> List[Dict]:
        """Create exploitation plan using LLM"""
        print("\n" + "="*60)
        print("PHASE 4: EXPLOITATION PLANNING")
        print("="*60)
        
        self.reporter.add_step("PLANNING", "Creating exploitation plan")
        
        # Gather all intelligence
        intel = {
            'open_ports': self.knowledge_base['open_ports'],
            'services': self.knowledge_base['services'],
            'vulnerabilities': self.knowledge_base['vulnerabilities'],
            'enumeration': self.knowledge_base.get('enumeration_results', [])[:20]
        }
        
        # Ask LLM to create exploitation plan
        plan = self.llm.plan_exploitation(
            services=self.knowledge_base['services'],
            enum_results=self.knowledge_base.get('enumeration_results', [])
        )
        
        # Format plan for display
        plan_summary = []
        for step in plan[:10]:  # Limit to first 10 steps
            step_info = f"Step {step.get('step_number', '?')}: {step.get('technique', 'Unknown')} -> {step.get('target_service', 'Unknown')}"
            plan_summary.append(step_info)
        
        self.reporter.add_step("PLAN_CREATED", f"Exploitation plan created:\n{chr(10).join(plan_summary)}")
        
        self.knowledge_base['exploitation_plan'] = plan
        self.decision_log.append({
            'phase': 'planning',
            'decision': 'exploitation_plan',
            'plan': plan
        })
        
        return plan
    
    def _run_exploitation_phase(self, plan: List[Dict]):
        """Phase 5: Execute exploitation"""
        print("\n" + "="*60)
        print("PHASE 5: EXPLOITATION")
        print("="*60)
        
        self.reporter.add_step("PHASE_5", "Executing exploitation plan")
        
        # Execute each step in the plan
        for step in plan[:15]:  # Limit steps to prevent infinite loops
            technique = step.get('technique', '')
            target = step.get('target_service', '')
            command = step.get('command', '')
            
            print(f"\n[*] Attempting: {technique} on {target}")
            self.reporter.add_step("EXPLOIT_ATTEMPT", f"{technique} on {target}")
            
            result = self._execute_exploitation_step(step)
            
            if result.get('success'):
                self.reporter.add_step("EXPLOIT_SUCCESS", f"{technique} succeeded")
                self.knowledge_base['exploits_tried'].append({
                    'technique': technique,
                    'success': True,
                    'result': result
                })
                
                # Check if we got user access
                if result.get('user_flag'):
                    self.knowledge_base['user_access'] = True
                    self.knowledge_base['user_flag'] = result['user_flag']
                    self.reporter.set_flag('user', result['user_flag'])
                    print(f"[+] User flag obtained: {result['user_flag']}")
                    break  # Move to privilege escalation
                
            else:
                self.knowledge_base['exploits_tried'].append({
                    'technique': technique,
                    'success': False,
                    'result': result
                })
        
        # If no plan succeeded, try automated exploitation
        if not self.knowledge_base['user_access']:
            print("[*] Plan-based exploitation didn't succeed, trying automated exploitation...")
            enum_results = self.knowledge_base.get('enumeration_results', [])
            user_flag = self.exploiter.get_user_shell(enum_results)
            
            if user_flag:
                self.knowledge_base['user_access'] = True
                self.knowledge_base['user_flag'] = user_flag
                self.reporter.set_flag('user', user_flag)
                print(f"[+] User flag obtained: {user_flag}")
    
    def _execute_exploitation_step(self, step: Dict) -> Dict[str, Any]:
        """Execute a single exploitation step"""
        technique = step.get('technique', '').lower()
        command = step.get('command', '')
        target = step.get('target_service', '').lower()
        
        result = {'success': False, 'output': '', 'user_flag': None}
        
        try:
            # SSH brute force
            if 'ssh' in target and ('brute' in technique or 'password' in technique):
                creds = [('root', 'root'), ('admin', 'admin'), ('user', 'user'), 
                         ('htb', 'htb'), ('root', 'password')]
                for username, password in creds:
                    ssh_result = self.executor.ssh_connect(username, password)
                    if ssh_result.get('success'):
                        result['success'] = True
                        result['output'] = f"SSH access as {username}"
                        # Try to get flag
                        flag_result = self.executor.file_search('user.txt', '/home')
                        if flag_result.get('stdout'):
                            result['user_flag'] = flag_result['stdout']
                        break
            
            # Web exploitation
            elif 'http' in target:
                if 'lfi' in technique or 'file inclusion' in technique:
                    # Try common LFI paths
                    lfi_paths = ['/etc/passwd', 'php://filter/convert.base64-encode/resource=index.php']
                    protocol = 'https' if '443' in target else 'http'
                    for lfi_path in lfi_paths:
                        url = f"{protocol}://{self.target_ip}/?page={lfi_path}"
                        fetch_result = self.executor.curl_fetch(url)
                        if fetch_result.get('stdout') and 'root:' in fetch_result['stdout']:
                            result['success'] = True
                            result['output'] = f"LFI confirmed: {lfi_path}"
                            break
                
                elif 'directory' in technique:
                    # Use directory brute force results
                    protocol = 'https' if self.knowledge_base['services'].get(443) else 'http'
                    port = 443 if self.knowledge_base['services'].get(443) else 80
                    url = f"{protocol}://{self.target_ip}:{port}"
                    dirs = self.executor.directory_bruteforce(url)
                    if dirs:
                        result['success'] = True
                        result['output'] = f"Found directories: {dirs}"
                
                elif 'backup' in technique or 'config' in technique:
                    # Check for exposed files
                    exposed_files = ['/.git/config', '/.env', '/backup.zip', '/config.php.bak']
                    protocol = 'https' if self.knowledge_base['services'].get(443) else 'http'
                    for filepath in exposed_files:
                        url = f"{protocol}://{self.target_ip}{filepath}"
                        fetch_result = self.executor.curl_fetch(url)
                        if fetch_result.get('success') and len(fetch_result.get('body', '')) > 0:
                            result['success'] = True
                            result['output'] = f"Exposed file found: {filepath}"
                            # Extract credentials if any
                            creds = self.researcher.extract_credentials_from_page(fetch_result['body'])
                            if creds:
                                result['credentials'] = creds
            
            # SMB exploitation
            elif 'smb' in target:
                if 'share' in technique or 'enumeration' in technique:
                    smb_result = self.executor.smb_enum_shares()
                    if smb_result.get('stdout') and 'IPC' in smb_result['stdout']:
                        result['success'] = True
                        result['output'] = smb_result['stdout'][:500]
            
            # MySQL exploitation
            elif 'mysql' in target:
                if 'anonymous' in technique or 'no password' in technique:
                    mysql_result = self.executor.mysql_connect()
                    if mysql_result.get('success'):
                        result['success'] = True
                        result['output'] = "MySQL root access without password"
                        # Try to read files
                        read_result = self.executor.mysql_query(
                            "SELECT LOAD_FILE('/etc/passwd');"
                        )
                        if read_result.get('stdout'):
                            result['file_read'] = read_result['stdout'][:500]
            
            # Redis exploitation
            elif 'redis' in target:
                if 'no auth' in technique or 'anonymous' in technique:
                    redis_result = self.executor.redis_info()
                    if redis_result.get('stdout') and 'redis_version' in redis_result['stdout']:
                        result['success'] = True
                        result['output'] = "Redis accessible without authentication"
            
            # Default: try to execute provided command
            elif command:
                exec_result = self.executor.execute(command.split(), shell=True)
                if exec_result.get('success'):
                    result['success'] = True
                    result['output'] = exec_result.get('stdout', '')
        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def _run_privilege_escalation_phase(self):
        """Phase 6: Privilege escalation"""
        print("\n" + "="*60)
        print("PHASE 6: PRIVILEGE ESCALATION")
        print("="*60)
        
        self.reporter.add_step("PHASE_6", "Attempting privilege escalation")
        
        # Get system info using the exploiter
        enum_results = self.knowledge_base.get('enumeration_results', [])
        
        # Ask LLM for privesc suggestions
        system_info = "\n".join(enum_results[:30])
        privesc_suggestions = self.llm.suggest_privilege_escalation(
            system_info=system_info,
            user_context=f"Target: {self.target_ip}, User access obtained"
        )
        
        # Try automated privilege escalation
        root_flag = self.exploiter.get_root_shell(enum_results)
        
        if root_flag:
            self.knowledge_base['root_access'] = True
            self.knowledge_base['root_flag'] = root_flag
            self.reporter.set_flag('root', root_flag)
            print(f"[+] Root flag obtained: {root_flag}")
        else:
            print("[-] Could not obtain root flag through automated means")
            self.reporter.add_step("PRIVESC_RESULT", "Root flag not obtained")
    
    def _generate_final_report(self, start_time: datetime):
        """Generate final assessment report"""
        print("\n" + "="*60)
        print("PHASE 7: REPORT GENERATION")
        print("="*60)
        
        end_time = datetime.now()
        duration = end_time - start_time
        
        self.reporter.add_step("END", f"Assessment completed at {end_time}")
        self.reporter.add_step("DURATION", f"Total duration: {duration}")
        
        # Add AI analysis to report
        ai_summary = self._generate_ai_summary()
        self.reporter.add_step("AI_ANALYSIS", ai_summary)
        
        # Save report
        self.reporter.save_report('report.md')
        print(f"\n[*] Report saved to report.md")
    
    def _generate_ai_summary(self) -> str:
        """Generate AI-powered summary of the assessment"""
        summary_data = {
            'target': self.target_ip,
            'open_ports': len(self.knowledge_base['open_ports']),
            'services': len(self.knowledge_base['services']),
            'vulnerabilities': len(self.knowledge_base['vulnerabilities']),
            'exploits_tried': len(self.knowledge_base['exploits_tried']),
            'user_access': self.knowledge_base['user_access'],
            'root_access': self.knowledge_base['root_access']
        }
        
        # Ask LLM for summary
        prompt = f"""
Summarize the penetration test assessment:

Target: {self.target_ip}
Open Ports: {summary_data['open_ports']}
Services Enumerated: {summary_data['services']}
Vulnerabilities Found: {summary_data['vulnerabilities']}
Exploits Attempted: {summary_data['exploits_tried']}
User Access: {'Yes' if summary_data['user_access'] else 'No'}
Root Access: {'Yes' if summary_data['root_access'] else 'No'}

Provide a brief executive summary and key recommendations.
"""
        summary = self.llm._call_llm(prompt)
        return summary[:2000]  # Limit summary length
    
    def get_assessment_summary(self) -> Dict[str, Any]:
        """Get summary of assessment results"""
        return {
            'target': self.target_ip,
            'state': self.state.value,
            'open_ports': self.knowledge_base['open_ports'],
            'services': self.knowledge_base['services'],
            'vulnerabilities': self.knowledge_base['vulnerabilities'],
            'user_flag': self.knowledge_base['user_flag'],
            'root_flag': self.knowledge_base['root_flag'],
            'user_access': self.knowledge_base['user_access'],
            'root_access': self.knowledge_base['root_access'],
            'action_history': self.action_history,
            'decision_log': self.decision_log
        }
    
    def interact(self, user_input: str) -> str:
        """
        Interactive mode - allow user to ask questions or give commands
        """
        # Process user input through LLM
        context = f"""
Current Assessment State:
- Target: {self.target_ip}
- Open Ports: {self.knowledge_base['open_ports']}
- Services: {self.knowledge_base['services']}
- User Access: {self.knowledge_base['user_access']}
- Root Access: {self.knowledge_base['root_access']}

User Request: {user_input}
"""
        response = self.llm._call_llm(context)
        return response