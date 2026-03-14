#!/usr/bin/env python3
"""
Scanner Module - Port scanning and service enumeration
"""

import subprocess
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional


class Scanner:
    def __init__(self, target_ip: str, port_range: str = "1-65535", verbose: bool = False):
        self.target_ip = target_ip
        self.port_range = port_range
        self.verbose = verbose
        self.open_ports = []
        self.services = {}
    
    def scan_ports(self) -> List[int]:
        """
        Perform initial port scan using nmap
        Returns list of open ports
        """
        print(f"[*] Scanning ports {self.port_range} on {self.target_ip}")
        
        # Fast scan first for common ports
        try:
            cmd = [
                'nmap', '-sS', '-T4', '--min-rate', '1000',
                '-p', self.port_range,
                '-oX', '-', self.target_ip
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                # Parse XML output
                root = ET.fromstring(result.stdout)
                for port in root.findall('.//port'):
                    state = port.find('state')
                    port_id = port.get('portid')
                    if state is not None and state.get('state') == 'open':
                        self.open_ports.append(int(port_id))
                        
        except subprocess.TimeoutExpired:
            print("[!] Port scan timed out")
        except Exception as e:
            print(f"[!] Error during port scan: {e}")
        
        # Fallback: parse text output if XML parsing fails
        if not self.open_ports:
            try:
                cmd = ['nmap', '-sS', '-T4', '-p', self.port_range, self.target_ip]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                
                for line in result.stdout.split('\n'):
                    match = re.match(r'(\d+)/tcp\s+open', line)
                    if match:
                        self.open_ports.append(int(match.group(1)))
            except Exception as e:
                print(f"[!] Fallback scan error: {e}")
        
        print(f"[+] Found {len(self.open_ports)} open ports: {self.open_ports}")
        return self.open_ports
    
    def enumerate_services(self) -> Dict[int, str]:
        """
        Enumerate services running on open ports
        Returns dict of port -> service info
        """
        if not self.open_ports:
            print("[-] No open ports to enumerate")
            return {}
        
        print("[*] Enumerating services...")
        ports_str = ','.join(map(str, self.open_ports))
        
        try:
            cmd = [
                'nmap', '-sV', '-sC', '-O',
                '-p', ports_str,
                '-oX', '-', self.target_ip
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            
            if result.returncode == 0:
                root = ET.fromstring(result.stdout)
                for port in root.findall('.//port'):
                    port_id = port.get('portid')
                    service = port.find('service')
                    if service is not None:
                        product = service.get('product', '')
                        version = service.get('version', '')
                        extrainfo = service.get('extrainfo', '')
                        script_results = []
                        
                        for script in port.findall('.//script'):
                            script_id = script.get('id', '')
                            output = script.get('output', '')
                            script_results.append(f"{script_id}: {output}")
                        
                        service_info = f"{product} {version} {extrainfo}".strip()
                        if script_results:
                            service_info += " | Scripts: " + "; ".join(script_results)
                        
                        self.services[int(port_id)] = service_info
                        
        except subprocess.TimeoutExpired:
            print("[!] Service enumeration timed out")
        except Exception as e:
            print(f"[!] Error during service enumeration: {e}")
        
        # Fallback service detection
        if not self.services:
            for port in self.open_ports:
                self.services[port] = self._detect_service_fallback(port)
        
        return self.services
    
    def _detect_service_fallback(self, port: int) -> str:
        """Fallback service detection based on port number"""
        common_services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            111: "RPCbind",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            993: "IMAPS",
            995: "POP3S",
            1433: "MSSQL",
            1521: "Oracle",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Proxy",
            27017: "MongoDB"
        }
        return common_services.get(port, "Unknown")
    
    def get_osp_guess(self) -> str:
        """Get OS detection results"""
        try:
            cmd = ['nmap', '-O', self.target_ip]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            # Parse OS info from output
            for line in result.stdout.split('\n'):
                if 'OS details:' in line:
                    return line.split('OS details:')[1].strip()
        except Exception as e:
            print(f"[!] OS detection error: {e}")
        
        return "Unknown"