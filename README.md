# HTB AI Agent

An automated penetration testing agent for Hack The Box machines. This tool performs comprehensive security assessments including port scanning, service enumeration, vulnerability detection, exploitation attempts, and automatic flag capture.

## Features

- **Automated Port Scanning**: Uses Nmap to discover open ports and services
- **Service Enumeration**: Deep enumeration of discovered services (HTTP, SMB, NFS, FTP, SSH, SNMP, MySQL, Redis, RDP)
- **Web Application Testing**: Directory brute-forcing, technology detection, Nikto integration
- **Exploitation Modules**: Automated exploitation attempts for common vulnerabilities
- **Privilege Escalation**: Checks for sudo misconfigurations, SUID binaries, kernel exploits
- **Flag Capture**: Automatic detection and capture of user.txt and root.txt flags
- **Detailed Reporting**: Generates comprehensive markdown reports with step-by-step methodology

## Requirements

### System Requirements
- Python 3.8+
- Linux or macOS

### Required External Tools

The agent requires several security tools to be installed:

| Tool | Purpose | Installation |
|------|---------|--------------|
| nmap | Port scanning | `apt install nmap` or `brew install nmap` |
| curl | HTTP requests | Pre-installed on most systems |
| smbclient | SMB enumeration | `apt install smbclient` or `brew install samba` |
| nikto | Web vulnerability scanning | `apt install nikto` or `brew install nikto` |
| enum4linux | SMB user enumeration | `apt install enum4linux` or `brew install enum4linux` |
| snmpwalk | SNMP enumeration | `apt install snmp` or `brew install net-snmp` |
| mysql | MySQL enumeration | `apt install mysql-client` or `brew install mysql-client` |
| redis-cli | Redis enumeration | `apt install redis-tools` or `brew install redis` |
| sshpass | SSH password auth | `apt install sshpass` or `brew install hudochenkov/sshpass/sshpass` |
| gobuster | Directory brute-forcing | `apt install gobuster` or `brew install gobuster` |

### Python Dependencies

Install with:
```bash
pip install -r requirements.txt
```

## Installation

1. Clone or download the HTB Agent:
```bash
git clone <repository-url>
cd htb-agent
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
```

3. Install required system tools:
```bash
# Run the built-in tool checker
python main.py --install
```

Or manually on Debian/Ubuntu:
```bash
sudo apt update
sudo apt install -y nmap curl smbclient nikto enum4linux snmp mysql-client redis-tools sshpass gobuster
```

On macOS with Homebrew:
```bash
brew install nmap curl samba nikto enum4linux net-snmp mysql-client redis sshpass gobuster
```

## Usage

### Basic Usage

```bash
python main.py <target_ip>
```

Example:
```bash
python main.py 10.10.10.10
```

### Command Line Options

```
usage: main.py [-h] [--ports PORTS] [--output OUTPUT] [--install] [--verbose] target_ip

Hack The Box AI Agent

positional arguments:
  target_ip            Target IP address

optional arguments:
  -h, --help           Show help message and exit
  --ports PORTS        Port range to scan (default: 1-65535)
  --output OUTPUT      Output report filename base (default: report)
  --install            Install required tools
  --verbose, -v        Verbose output
```

### Examples

**Full scan with default settings:**
```bash
python main.py 10.10.10.10
```

**Scan specific ports:**
```bash
python main.py 10.10.10.10 --ports 21,22,80,443,445
```

**Custom output filename:**
```bash
python main.py 10.10.10.10 --output.htb-machine-10
```

**Check and install tools:**
```bash
python main.py --install
```

## Project Structure

```
htb-agent/
├── main.py                 # Main entry point
├── config.py               # Configuration settings
├── requirements.txt        # Python dependencies
├── README.md               # This file
├── core/
│   ├── __init__.py         # Core package init
│   ├── scanner.py          # Port scanning and service detection
│   ├── enumerator.py       # Deep service enumeration
│   ├── exploiter.py        # Exploitation and privilege escalation
│   └── reporter.py         # Report generation
└── utils/
    ├── __init__.py         # Utils package init
    └── install.py          # Tool installation utilities
```

## How It Works

### Phase 1: Port Scanning
- Performs fast Nmap SYN scan to discover open ports
- Parses XML output for accurate results
- Identifies all accessible TCP ports

### Phase 2: Service Enumeration
- Runs Nmap version detection (-sV) and default scripts (-sC)
- Identifies service versions and configurations
- Attempts OS detection

### Phase 3: Deep Enumeration
For each discovered service, performs targeted enumeration:
- **HTTP/HTTPS**: Directory brute-forcing, technology detection, Nikto scan, header analysis
- **SMB**: Share enumeration, user enumeration with enum4linux
- **NFS**: Export listing with showmount
- **FTP**: Anonymous access check
- **SSH**: Banner grabbing, version detection
- **SNMP**: Community string brute-forcing
- **MySQL**: Empty password check
- **Redis**: Authentication bypass check
- **RDP**: Access verification

### Phase 4: Exploitation
Tries various exploitation techniques:
- Common credential brute-forcing (SSH, SMB, MySQL)
- Web vulnerabilities (LFI, command injection, exposed files)
- Anonymous FTP access
- .git and .env exposure
- Backup file analysis for credentials

### Phase 5: Privilege Escalation
If initial access is obtained:
- Sudo misconfiguration checks (NOPASSWD)
- SUID binary enumeration
- Kernel exploit matching
- Cron job analysis
- Password reuse attempts

### Phase 6: Report Generation
Generates a comprehensive markdown report including:
- Executive summary
- Findings with severity ratings
- Step-by-step methodology
- Captured flags (if any)
- Tools used
- Recommendations

## Output

The agent generates a detailed report in markdown format (default: `report.md`):

```markdown
# Hack The Box Penetration Test Report

**Target IP:** 10.10.10.10
**Assessment Date:** 2024-01-15 10:30:00

## Executive Summary
...

## Objectives Status
| Objective | Status |
|-----------|--------|
| User Flag | ✓ Captured |
| Root Flag | ✗ Not Captured |

## Step-by-Step Methodology
...

## Captured Flags

### User Flag
```
flag{abc123...}
```
```

## Limitations

- Automated exploitation is limited to common, low-risk techniques
- Manual verification is recommended for all findings
- Some advanced exploitation scenarios require custom payloads
- Privilege escalation may require interactive sessions
- Network conditions may affect scan reliability

## Legal Disclaimer

This tool is intended for educational purposes and authorized penetration testing only. 

**IMPORTANT**: Only use this tool against systems you have explicit permission to test:
- Your own lab environment
- Hack The Box platforms
- Systems with written authorization

Unauthorized access to computer systems is illegal in most jurisdictions.

## Contributing

Contributions are welcome! Areas for improvement:
- Additional exploitation modules
- Improved flag detection algorithms
- More enumeration techniques
- HTML report generation
- Integration with other tools (Metasploit, searchsploit)

## License

MIT License - See LICENSE file for details.

## Support

For issues, questions, or contributions, please open an issue on the project repository.

---

*Happy Hacking! Use responsibly and ethically.*