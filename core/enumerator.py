#!/usr/bin/env python3
"""
Enumerator Module - Deep service enumeration
"""

import subprocess
import re
import os
from typing import Dict, List, Optional
from urllib.parse import urlparse


class Enumerator:
    def __init__(self, target_ip: str, verbose: bool = False):
        self.target_ip = target_ip
        self.verbose = verbose
        self.results = []
        self.web_dirs = []
        self.smb_shares = []
        self.nfs_shares = []
        
    def run_enumeration(self, services: Dict[int, str]) -> List[str]:
        """
        Run comprehensive enumeration based on discovered services
        """
        results = []
        
        for port, service in services.items():
            service_lower = service.lower()
            
            # HTTP/HTTPS enumeration
            if 'http' in service_lower or port in [80, 443, 8080, 8443, 8000]:
                results.extend(self.enumerate_http(port, 'https' in service_lower or port == 443))
            
            # SMB enumeration
            if 'smb' in service_lower or port in [139, 445]:
                results.extend(self.enumerate_smb())
            
            # NFS enumeration
            if 'nfs' in service_lower or port == 2049:
                results.extend(self.enumerate_nfs())
            
            # FTP enumeration
            if 'ftp' in service_lower or port == 21:
                results.extend(self.enumerate_ftp())
            
            # SSH enumeration
            if 'ssh' in service_lower or port == 22:
                results.extend(self.enumerate_ssh())
            
            # SNMP enumeration
            if 'snmp' in service_lower or port == 161:
                results.extend(self.enumerate_snmp())
            
            # MySQL enumeration
            if 'mysql' in service_lower or port == 3306:
                results.extend(self.enumerate_mysql())
            
            # Redis enumeration
            if 'redis' in service_lower or port == 6379:
                results.extend(self.enumerate_redis())
            
            # RDP enumeration
            if 'rdp' in service_lower or port == 3389:
                results.extend(self.enumerate_rdp())
        
        return results
    
    def enumerate_http(self, port: int, ssl: bool = False) -> List[str]:
        """Enumerate HTTP/HTTPS services"""
        results = []
        protocol = "https" if ssl else "http"
        base_url = f"{protocol}://{self.target_ip}:{port}"
        
        print(f"[*] Enumerating HTTP on port {port}")
        
        # Get title and headers
        try:
            cmd = ['curl', '-s', '-k', '-I', '--connect-timeout', '5', base_url]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                results.append(f"HTTP Headers on port {port}: {result.stdout[:500]}")
        except Exception as e:
            results.append(f"HTTP header fetch failed: {e}")
        
        # Get page title
        try:
            cmd = ['curl', '-s', '-k', '--connect-timeout', '5', base_url]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                title_match = re.search(r'<title>([^<]+)</title>', result.stdout, re.IGNORECASE)
                if title_match:
                    results.append(f"HTTP Title on port {port}: {title_match.group(1)}")
        except Exception:
            pass
        
        # Directory brute forcing
        results.extend(self._brute_directories(base_url, ssl))
        
        # Nikto scan
        results.extend(self._run_nikto(port, ssl))
        
        # Check for common web technologies
        results.extend(self._detect_web_tech(base_url))
        
        return results
    
    def _brute_directories(self, base_url: str, ssl: bool) -> List[str]:
        """Brute force common directories"""
        results = []
        dirs = [
            '/', '/admin', '/login', '/administrator', '/wp-admin', 
            '/wp-login.php', '/phpmyadmin', '/pma', '/mysql', '/backup',
            '/config', '/.git', '/.env', '/api', '/v1', '/v2', '/assets',
            '/images', '/uploads', '/files', '/download', '/tmp', '/test',
            '/shell', '/cmd', '/command', '/console', '/debug', '/dev'
        ]
        
        protocol = "https" if ssl else "http"
        
        for directory in dirs:
            try:
                url = f"{base_url}{directory}"
                cmd = ['curl', '-s', '-k', '-o', '/dev/null', '-w', '%{http_code}', 
                       '--connect-timeout', '3', url]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0:
                    status = result.stdout.strip()
                    if status in ['200', '301', '302', '403']:
                        results.append(f"Found directory: {url} (HTTP {status})")
                        self.web_dirs.append(directory)
            except Exception:
                continue
        
        return results
    
    def _run_nikto(self, port: int, ssl: bool = False) -> List[str]:
        """Run Nikto web vulnerability scan"""
        results = []
        print(f"[*] Running Nikto on port {port}...")
        
        try:
            cmd = ['nikto', '-h', self.target_ip, '-p', str(port), '-nossl']
            if ssl:
                cmd = ['nikto', '-h', self.target_ip, '-p', str(port), '-ssl']
            
            cmd.extend(['-timeout', '30', '-maxtime', '300'])
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            
            if result.returncode == 0:
                # Extract interesting findings
                for line in result.stdout.split('\n'):
                    if '+ ' in line and ('admin' in line.lower() or 
                                          'login' in line.lower() or
                                          'config' in line.lower() or
                                          'backup' in line.lower()):
                        results.append(f"Nikto: {line}")
        except FileNotFoundError:
            results.append("Nikto not installed, skipping...")
        except subprocess.TimeoutExpired:
            results.append("Nikto scan timed out")
        except Exception as e:
            results.append(f"Nikto error: {e}")
        
        return results
    
    def _detect_web_tech(self, url: str) -> List[str]:
        """Detect web technologies in use"""
        results = []
        
        try:
            cmd = ['curl', '-s', '-k', '--connect-timeout', '5', url]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                content = result.stdout.lower()
                
                tech_indicators = {
                    'WordPress': ['wp-content', 'wp-includes'],
                    'Joomla': ['joomla', 'com_content'],
                    'Drupal': ['drupal', 'sites/default'],
                    'Django': ['csrftoken', 'django'],
                    'Ruby on Rails': ['rails', 'csrf-token'],
                    'ASP.NET': ['__viewstate', 'asp.net'],
                    'PHP': ['phpsessid'],
                    'jQuery': ['jquery'],
                    'Angular': ['ng-app', 'ng-controller'],
                    'React': ['react', 'react-dom']
                }
                
                for tech, indicators in tech_indicators.items():
                    for indicator in indicators:
                        if indicator in content:
                            results.append(f"Web technology detected: {tech}")
                            break
        except Exception as e:
            pass
        
        return results
    
    def enumerate_smb(self) -> List[str]:
        """Enumerate SMB shares"""
        results = []
        print("[*] Enumerating SMB...")
        
        # Enumerate shares
        try:
            cmd = ['smbclient', '-L', self.target_ip, '-N']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                results.append(f"SMB Shares (anonymous):\n{result.stdout}")
                
                # Parse share names
                for line in result.stdout.split('\n'):
                    parts = line.split()
                    if parts and parts[0].startswith('\\'):
                        share_name = parts[0].replace('\\', '')
                        if share_name and share_name not in ['IPC$', 'Print$']:
                            self.smb_shares.append(share_name)
        except FileNotFoundError:
            results.append("smbclient not installed, skipping SMB enumeration...")
        except Exception as e:
            results.append(f"SMB enumeration error: {e}")
        
        # Try to connect to discovered shares
        for share in self.smb_shares:
            try:
                cmd = ['smbclient', f'//{self.target_ip}/{share}', '-N', '-c', 'ls']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if result.returncode == 0 and result.stdout.strip():
                    results.append(f"SMB Share {share} contents:\n{result.stdout[:1000]}")
            except Exception:
                continue
        
        # enum4linux
        try:
            cmd = ['enum4linux', self.target_ip]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                # Extract users
                user_match = re.findall(r'\[+\] Found user: ([^\n]+)', result.stdout)
                if user_match:
                    results.append(f"SMB Users found: {', '.join(user_match)}")
        except FileNotFoundError:
            pass
        except Exception as e:
            results.append(f"enum4linux error: {e}")
        
        return results
    
    def enumerate_nfs(self) -> List[str]:
        """Enumerate NFS shares"""
        results = []
        print("[*] Enumerating NFS...")
        
        try:
            cmd = ['showmount', '-e', self.target_ip]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                results.append(f"NFS Exports:\n{result.stdout}")
                
                # Parse export paths
                for line in result.stdout.split('\n'):
                    if ':' in line:
                        parts = line.split(':')
                        if len(parts) > 0 and parts[0].strip():
                            self.nfs_shares.append(parts[0].strip())
        except FileNotFoundError:
            results.append("showmount not installed, skipping NFS enumeration...")
        except Exception as e:
            results.append(f"NFS enumeration error: {e}")
        
        return results
    
    def enumerate_ftp(self) -> List[str]:
        """Enumerate FTP service"""
        results = []
        print("[*] Enumerating FTP...")
        
        # Try anonymous login
        try:
            cmd = ['curl', '-s', f'ftp://{self.target_ip}/', '--connect-timeout', '10']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                results.append(f"FTP anonymous access possible:\n{result.stdout[:500]}")
        except Exception as e:
            pass
        
        return results
    
    def enumerate_ssh(self) -> List[str]:
        """Enumerate SSH service"""
        results = []
        print("[*] Enumerating SSH...")
        
        # Get SSH banner
        try:
            cmd = ['ssh', '-v', '-o', 'ConnectTimeout=5', 
                   '-o', 'BatchMode=yes', f'@{self.target_ip}']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            stderr = result.stderr.lower()
            version_match = re.search(r'openssh_([\d.]+)', stderr)
            if version_match:
                results.append(f"SSH Version: OpenSSH {version_match.group(1)}")
        except Exception:
            pass
        
        return results
    
    def enumerate_snmp(self) -> List[str]:
        """Enumerate SNMP service"""
        results = []
        print("[*] Enumerating SNMP...")
        
        communities = ['public', 'private', 'admin', 'manager', 'test', 'default']
        
        for community in communities:
            try:
                cmd = ['snmpwalk', '-v2c', '-c', community, self.target_ip, 
                       '1.3.6.1.2.1.1', '-O', 'U', '-t', '5']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0 and result.stdout.strip():
                    results.append(f"SNMP community '{community}' works!")
                    results.append(f"SNMP Info: {result.stdout[:500]}")
                    break
            except FileNotFoundError:
                results.append("snmpwalk not installed, skipping SNMP enumeration...")
                break
            except Exception:
                continue
        
        return results
    
    def enumerate_mysql(self) -> List[str]:
        """Enumerate MySQL service"""
        results = []
        print("[*] Enumerating MySQL...")
        
        # Try anonymous/blank password
        try:
            cmd = ['mysql', '-h', self.target_ip, '-u', 'root', 
                   '-e', 'SELECT 1;', '-s', '-N']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                results.append("WARNING: MySQL root login without password possible!")
        except Exception:
            pass
        
        return results
    
    def enumerate_redis(self) -> List[str]:
        """Enumerate Redis service"""
        results = []
        print("[*] Enumerating Redis...")
        
        # Try to connect without auth
        try:
            cmd = ['redis-cli', '-h', self.target_ip, 'INFO']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and 'redis_version' in result.stdout:
                results.append("WARNING: Redis accessible without authentication!")
                results.append(f"Redis Info: {result.stdout[:500]}")
        except FileNotFoundError:
            results.append("redis-cli not installed, skipping Redis enumeration...")
        except Exception:
            pass
        
        return results
    
    def enumerate_rdp(self) -> List[str]:
        """Enumerate RDP service"""
        results = []
        print("[*] Enumerating RDP...")
        
        # Check for anonymous RDP
        try:
            cmd = ['xfreerdp', '/v:' + self.target_ip, '/cert:ignore', 
                   '/u:', '/p:', '+auth-only', '/timeout:5000']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                results.append("RDP allows some form of access")
        except FileNotFoundError:
            results.append("xfreerdp not installed, skipping RDP enumeration...")
        except Exception as e:
            pass
        
        return results