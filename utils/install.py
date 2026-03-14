#!/usr/bin/env python3
"""
Utility module for installing required tools
"""

import subprocess
import sys
import os
import platform


def check_and_install_tools():
    """Check and install all required tools"""
    
    print("=" * 60)
    print("HTB Agent - Tool Installation Check")
    print("=" * 60)
    
    system = platform.system()
    
    # Required tools and their installation commands
    tools = {
        'nmap': {
            'check': ['nmap', '--version'],
            'install': {
                'Darwin': 'brew install nmap',
                'Linux': 'apt-get update && apt-get install -y nmap'
            }
        },
        'curl': {
            'check': ['curl', '--version'],
            'install': {
                'Darwin': 'brew install curl',
                'Linux': 'apt-get update && apt-get install -y curl'
            }
        },
        'smbclient': {
            'check': ['smbclient', '-V'],
            'install': {
                'Darwin': 'brew install samba',
                'Linux': 'apt-get update && apt-get install -y smbclient'
            }
        },
        'nikto': {
            'check': ['nikto', '-Version'],
            'install': {
                'Darwin': 'brew install nikto',
                'Linux': 'apt-get update && apt-get install -y nikto'
            }
        },
        'enum4linux': {
            'check': ['enum4linux', '-h'],
            'install': {
                'Darwin': 'brew install enum4linux',
                'Linux': 'apt-get update && apt-get install -y enum4linux'
            }
        },
        'snmpwalk': {
            'check': ['snmpwalk', '-v'],
            'install': {
                'Darwin': 'brew install net-snmp',
                'Linux': 'apt-get update && apt-get install -y snmp'
            }
        },
        'mysql': {
            'check': ['mysql', '--version'],
            'install': {
                'Darwin': 'brew install mysql-client',
                'Linux': 'apt-get update && apt-get install -y mysql-client'
            }
        },
        'redis-cli': {
            'check': ['redis-cli', '--version'],
            'install': {
                'Darwin': 'brew install redis',
                'Linux': 'apt-get update && apt-get install -y redis-tools'
            }
        },
        'sshpass': {
            'check': ['sshpass', '-V'],
            'install': {
                'Darwin': 'brew install hudochenkov/sshpass/sshpass',
                'Linux': 'apt-get update && apt-get install -y sshpass'
            }
        },
        'xfreerdp': {
            'check': ['xfreerdp', '/version'],
            'install': {
                'Darwin': 'brew install freerdp',
                'Linux': 'apt-get update && apt-get install -y freerdp2-x11'
            }
        },
        'showmount': {
            'check': ['showmount', '--version'],
            'install': {
                'Darwin': 'brew install nfs-utils',
                'Linux': 'apt-get update && apt-get install -y nfs-common'
            }
        },
        'gobuster': {
            'check': ['gobuster', 'version'],
            'install': {
                'Darwin': 'brew install gobuster',
                'Linux': 'apt-get update && apt-get install -y gobuster'
            }
        }
    }
    
    installed = []
    missing = []
    
    # Check each tool
    for tool_name, tool_info in tools.items():
        try:
            result = subprocess.run(
                tool_info['check'],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                print(f"[+] {tool_name}: Installed")
                installed.append(tool_name)
            else:
                print(f"[-] {tool_name}: Not found")
                missing.append(tool_name)
        except FileNotFoundError:
            print(f"[-] {tool_name}: Not found")
            missing.append(tool_name)
        except subprocess.TimeoutExpired:
            print(f"[-] {tool_name}: Check timed out")
            missing.append(tool_name)
        except Exception as e:
            print(f"[-] {tool_name}: Error - {e}")
            missing.append(tool_name)
    
    print("\n" + "=" * 60)
    print("Summary")
    print("=" * 60)
    print(f"Installed: {len(installed)}/{len(tools)}")
    print(f"Missing: {len(missing)}/{len(tools)}")
    
    if missing:
        print("\n[-] Missing tools:")
        for tool in missing:
            print(f"  - {tool}")
        
        print("\nTo install missing tools, run one of the following:")
        print("")
        
        if system == 'Darwin':
            print("  macOS (Homebrew):")
            for tool in missing:
                if 'sshpass' in tool:
                    print(f"    brew install hudochenkov/sshpass/sshpass")
                else:
                    print(f"    brew install {tool}")
        else:
            print("  Linux (apt):")
            print(f"    sudo apt-get update && sudo apt-get install -y {' '.join(missing)}")
        
        print("")
        install_now = input("Install missing tools now? (y/n): ").strip().lower()
        if install_now == 'y':
            install_missing_tools(missing, system)
    else:
        print("\n[+] All required tools are installed!")
    
    # Check Python dependencies
    print("\n" + "=" * 60)
    print("Python Dependencies")
    print("=" * 60)
    check_python_deps()


def install_missing_tools(tools: list, system: str):
    """Install missing tools"""
    
    for tool in tools:
        print(f"\n[*] Installing {tool}...")
        
        if system == 'Darwin':
            if tool == 'sshpass':
                cmd = 'brew install hudochenkov/sshpass/sshpass'
            else:
                cmd = f'brew install {tool}'
        else:
            # Linux
            cmd = f'apt-get update && apt-get install -y {tool}'
        
        try:
            result = subprocess.run(cmd, shell=True, timeout=300)
            if result.returncode == 0:
                print(f"[+] {tool} installed successfully")
            else:
                print(f"[-] Failed to install {tool}")
        except subprocess.TimeoutExpired:
            print(f"[-] Installation of {tool} timed out")
        except Exception as e:
            print(f"[-] Error installing {tool}: {e}")


def check_python_deps():
    """Check and install Python dependencies"""
    
    required_deps = ['requests', 'beautifulsoup4']
    installed = []
    missing = []
    
    for dep in required_deps:
        try:
            __import__(dep.replace('-', '_'))
            print(f"[+] {dep}: Installed")
            installed.append(dep)
        except ImportError:
            print(f"[-] {dep}: Not found")
            missing.append(dep)
    
    if missing:
        print("\n[*] Installing missing Python dependencies...")
        try:
            pip_cmd = [sys.executable, '-m', 'pip', 'install'] + missing
            subprocess.run(pip_cmd, check=True)
            print("[+] Python dependencies installed")
        except subprocess.CalledProcessError as e:
            print(f"[-] Failed to install dependencies: {e}")
            print("    Try running: pip install " + " ".join(missing))


if __name__ == '__main__':
    check_and_install_tools()