# HTB-AI-Agent

An AI-powered automated penetration testing agent for Hack The Box machines. This tool uses **Qwen LLM** for intelligent decision making, combined with comprehensive security tools for automated exploitation and flag capture.

## Features

### AI-Powered Capabilities
- **Qwen LLM Integration**: Uses Alibaba's Qwen large language models for intelligent analysis and decision making
- **Automated Reasoning**: AI analyzes scan results and prioritizes attack vectors
- **Web Research**: Automatically searches Exploit-DB, GitHub, CVE Details, and other sources for vulnerabilities
- **Exploitation Planning**: LLM generates prioritized exploitation plans based on discovered services
- **Interactive Mode**: Chat with the AI agent during assessments for guidance and explanations

### Traditional Capabilities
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
- Linux (Kali Linux recommended) or macOS
- Internet connection (for AI features and web research)

### Qwen API Key
To use the AI features, you need a Qwen API key from Alibaba DashScope:
- Visit: https://dashscope.console.aliyun.com/
- Sign up and obtain your API key

### Required External Tools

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

```bash
pip install -r requirements.txt
```

## Installation

1. Clone or download the HTB-AI-Agent:
```bash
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

Or manually on Kali Linux:
```bash
sudo apt update
sudo apt install -y nmap curl smbclient nikto enum4linux snmp mysql-client redis-tools sshpass gobuster
```

On macOS with Homebrew:
```bash
brew install nmap curl samba nikto enum4linux net-snmp mysql-client redis sshpass gobuster
```

## Usage

### AI Mode (Recommended)

```bash
python main.py <target_ip> --api-key YOUR_QWEN_API_KEY
```

Example:
```bash
python main.py 10.10.10.10 --api-key sk-xxxxxxxxxxxx
```

### Classic Mode (Without AI)

```bash
python main.py <target_ip> --classic
```

### Command Line Options

```
usage: main.py [-h] [--api-key API_KEY] [--model MODEL] [--ports PORTS] 
               [--output OUTPUT] [--classic] [--interactive] [--install] 
               [--verbose] [--fast]
               [target_ip]

HTB-AI-Agent: AI-Powered Hack The Box Penetration Testing Agent

positional arguments:
  target_ip            Target IP address (e.g., 10.10.10.10)

optional arguments:
  -h, --help           Show help message and exit
  --api-key, -k API_KEY
                       Qwen LLM API Key (required for AI mode)
  --model, -m MODEL    Qwen model to use: qwen-turbo, qwen-plus, qwen-max
                       (default: qwen-plus)
  --ports, -p PORTS    Port range to scan (default: 1-65535)
  --output, -o OUTPUT  Output report filename base (default: report)
  --classic, -c        Use classic mode without AI assistance
  --interactive, -i    Enable interactive mode for Q&A during assessment
  --install            Install required tools
  --verbose, -v        Verbose output
  --fast               Fast scan mode (top 1000 ports only)
```

### Examples

**Full AI-powered assessment:**
```bash
python main.py 10.10.10.10 --api-key YOUR_API_KEY
```

**Scan specific ports:**
```bash
python main.py 10.10.10.10 --api-key YOUR_KEY --ports 21,22,80,443,445
```

**Interactive mode with Q&A:**
```bash
python main.py 10.10.10.10 --api-key YOUR_KEY --interactive
```

**Classic mode (no AI):**
```bash
python main.py 10.10.10.10 --classic
```

**Fast scan:**
```bash
python main.py 10.10.10.10 --api-key YOUR_KEY --fast
```

## Project Structure

```
htb-agent/
├── main.py                 # Main entry point
├── config.py               # Configuration settings (includes LLM config)
├── requirements.txt        # Python dependencies
├── README.md               # This file
├── core/
│   ├── __init__.py         # Core package init
│   ├── scanner.py          # Port scanning and service detection
│   ├── enumerator.py       # Deep service enumeration
│   ├── exploiter.py        # Exploitation and privilege escalation
│   ├── reporter.py         # Report generation
│   ├── llm.py              # Qwen LLM integration
│   ├── tool_executor.py    # Security tool execution framework
│   ├── researcher.py       # Web scraping and vulnerability research
│   └── agent.py            # AI agent orchestration engine
└── utils/
    ├── __init__.py         # Utils package init
    └── install.py          # Tool installation utilities
```

## How It Works (AI Mode)

### Phase 1: Port Scanning
- AI analyzes target and suggests scanning strategy
- Performs nmap SYN scan to discover open ports
- Parses results and identifies accessible services

### Phase 2: Service Enumeration
For each discovered service:
- **HTTP/HTTPS**: Headers, directory brute-forcing, Nikto scan
- **SMB**: Share enumeration with smbclient and enum4linux
- **NFS**: Export listing with showmount
- **FTP**: Anonymous access check
- **SSH**: Banner grabbing, version detection
- **SNMP**: Community string brute-forcing
- **MySQL/Redis**: Authentication checks
- AI analyzes enumeration results for vulnerabilities

### Phase 3: Vulnerability Research
- AI generates targeted search queries
- Searches Exploit-DB for known exploits
- Searches GitHub for exploit code
- Searches CVE Details for vulnerability information
- Searches Google for writeups and tutorials

### Phase 4: Exploitation Planning
- LLM analyzes all collected intelligence
- Generates prioritized exploitation plan
- Each step includes specific commands and expected outcomes

### Phase 5: Exploitation Execution
- Executes exploitation plan step by step
- Tries common credential attacks
- Web exploitation (LFI, command injection, exposed files)
- Service-specific exploits (MySQL, Redis, SMB)
- Automatically captures user flag upon success

### Phase 6: Privilege Escalation
- LLM suggests privesc techniques based on system info
- Checks sudo misconfigurations
- Enumerates SUID binaries
- Matches kernel version to known exploits
- Attempts to capture root flag

### Phase 7: Reporting
- Generates comprehensive markdown report
- Includes AI-powered analysis and recommendations
- Documents all steps taken and findings discovered
- Records captured flags

## Output

The agent generates a detailed report in markdown format (default: `report.md`):

```markdown
# Hack The Box Penetration Test Report

**Target IP:** 10.10.10.10
**Assessment Date:** 2024-01-15 10:30:00
**Mode:** AI-Powered (Qwen LLM)

## Executive Summary
...

## Objectives Status
| Objective | Status |
|-----------|--------|
| User Flag | ✓ Captured |
| Root Flag | ✓ Captured |

## AI Analysis
[LLM-generated analysis and recommendations]

## Step-by-Step Methodology
...

## Captured Flags

### User Flag
```
flag{abc123...}
```

### Root Flag
```
flag{def456...}
```
```

## Qwen LLM Models

| Model | Description | Use Case |
|-------|-------------|----------|
| qwen-turbo | Fast, cost-effective | Quick assessments |
| qwen-plus | Balanced performance | Default, recommended |
| qwen-max | Most capable | Complex targets |
| qwen-max-longcontext | Extended context | Large enumeration results |

## Limitations

- Automated exploitation is limited to common, low-risk techniques
- Manual verification is recommended for all findings
- Some advanced exploitation scenarios require custom payloads
- Privilege escalation may require interactive sessions
- Network conditions may affect scan reliability
- AI responses depend on Qwen API availability

## Security Considerations

- Store your API key securely, never commit to version control
- Only use against authorized targets (HTB, your own lab)
- The tool logs all commands executed - review before running in production
- Web research features send queries to public search engines

## Legal Disclaimer

This tool is intended for educational purposes and authorized penetration testing only.

**IMPORTANT**: Only use this tool against systems you have explicit permission to test:
- Your own lab environment
- Hack The Box platform
- Systems with written authorization

Unauthorized access to computer systems is illegal in most jurisdictions.

## Troubleshooting

### API Key Issues
- Verify your API key is correct
- Check your DashScope account balance
- Ensure network connectivity to dashscope.aliyuncs.com

### Tool Not Found Errors
- Run `python main.py --install` to check dependencies
- Install missing tools manually with your package manager

### Timeout Errors
- Some scans may take time; increase timeout in config.py if needed
- Network latency may affect results

## Contributing

Contributions are welcome! Areas for improvement:
- Additional exploitation modules
- Improved LLM prompts and reasoning
- More enumeration techniques
- Additional research sources
- HTML report generation
- Integration with other tools (Metasploit, searchsploit)

## License

MIT License - See LICENSE file for details.

## Support

For issues, questions, or contributions, please open an issue on the project repository.

---

*Happy Hacking! Use responsibly and ethically.*

**AI-Powered by Qwen LLM** | [Alibaba DashScope](https://dashscope.console.aliyun.com/)