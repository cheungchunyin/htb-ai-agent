#!/usr/bin/env python3
"""
Configuration settings for HTB Agent
"""

import os

# Target settings
class Target:
    # Timeout settings (seconds)
    SCAN_TIMEOUT = 300
    ENUM_TIMEOUT = 600
    EXPLOIT_TIMEOUT = 120
    
    # Port scan settings
    DEFAULT_PORT_RANGE = "1-65535"
    FAST_PORTS = "21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,5900,6379,8080,27017"
    
    # Common ports by service
    COMMON_PORTS = {
        'ftp': [21],
        'ssh': [22],
        'telnet': [23],
        'smtp': [25],
        'dns': [53],
        'http': [80, 8080, 8000],
        'https': [443, 8443],
        'smb': [139, 445],
        'mysql': [3306],
        'postgresql': [5432],
        'rdp': [3389],
        'vnc': [5900, 5901],
        'redis': [6379],
        'mongodb': [27017],
        'mssql': [1433],
    }


# LLM Settings (Qwen)
class LLM:
    # API Configuration
    DEFAULT_API_URL = "https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation"
    DEFAULT_MODEL = "qwen-plus"
    
    # Alternative models
    MODELS = {
        'qwen-turbo': 'Fast, cost-effective model',
        'qwen-plus': 'Balanced performance model (default)',
        'qwen-max': 'Most capable model',
        'qwen-max-longcontext': 'Extended context window model'
    }
    
    # Generation settings
    MAX_TOKENS = 2048
    TEMPERATURE = 0.7
    TOP_P = 0.9
    
    # Rate limiting
    REQUEST_TIMEOUT = 60
    MAX_RETRIES = 3
    RETRY_DELAY = 5


# Exploitation settings
class Exploitation:
    # Common credentials to try
    DEFAULT_USERS = ['root', 'admin', 'user', 'htb', 'test', 'guest', 'www-data', 'backup']
    DEFAULT_PASSWORDS = ['', 'password', '123456', 'admin', 'root', 'htb', 'password123', ' administrator']
    
    # Common password patterns
    PASSWORD_PATTERNS = [
        '{username}',
        '{username}123',
        '{username}!',
        '{Username}123',
        'Password1',
        'Welcome1',
    ]
    
    # Web shell locations
    SHELL_PATHS = [
        '/uploads/',
        '/images/',
        '/media/',
        '/tmp/',
        '/backup/',
        '/assets/',
    ]
    
    # Flag patterns
    FLAG_PATTERNS = [
        r'flag\{[^}]+\}',
        r'FLAG\{[^}]+\}',
        r'HTB\{[^}]+\}',
        r'[a-f0-9]{32}',  # MD5 hash format
    ]


# Enumeration settings  
class Enumeration:
    # Directory brute force list
    WEB_DIRS = [
        '/',
        '/admin',
        '/administrator',
        '/login',
        '/wp-admin',
        '/wp-login.php',
        '/phpmyadmin',
        '/pma',
        '/backup',
        '/config',
        '/.git',
        '/.env',
        '/api',
        '/v1',
        '/v2',
    ]
    
    # SNMP communities
    SNMP_COMMUNITIES = ['public', 'private', 'admin', 'manager', 'test', 'default']
    
    # LFI paths to try
    LFI_PATHS = [
        '/etc/passwd',
        '/etc/shadow',
        '/proc/self/environ',
        '/proc/version',
        '/var/log/auth.log',
        '/var/log/apache2/error.log',
        '/var/log/apache2/access.log',
    ]


# Reporting settings
class Reporting:
    # Output formats
    FORMATS = ['markdown', 'json', 'html']
    DEFAULT_FORMAT = 'markdown'
    
    # Default output directory
    OUTPUT_DIR = './reports'
    
    # Report sections
    SECTIONS = [
        'executive_summary',
        'findings',
        'methodology',
        'flags',
        'recommendations',
    ]


# Tool settings
class Tools:
    # Required external tools
    REQUIRED = [
        'nmap',
        'curl',
        'smbclient',
    ]
    
    # Optional tools (nice to have)
    OPTIONAL = [
        'nikto',
        'enum4linux',
        'snmpwalk',
        'mysql',
        'redis-cli',
        'sshpass',
        'gobuster',
        'wfuzz',
        'dirb',
    ]


# Logging settings
class Logging:
    LOG_LEVEL = 'INFO'
    LOG_FORMAT = '%(asctime)s - %(levelname)s - %(message)s'
    LOG_FILE = 'htb-agent.log'


# Create config dictionary for easy access
config = {
    'target': Target,
    'exploitation': Exploitation,
    'enumeration': Enumeration,
    'reporting': Reporting,
    'tools': Tools,
    'logging': Logging,
}