#!/usr/bin/env python3
"""
Reporter Module - Generate detailed penetration testing reports
"""

import os
from datetime import datetime
from typing import List, Dict, Optional


class Reporter:
    def __init__(self, target_ip: str):
        self.target_ip = target_ip
        self.steps = []
        self.findings = []
        self.flags = {
            'user': None,
            'root': None
        }
        self.start_time = datetime.now()
        
    def add_step(self, phase: str, description: str):
        """Add a step to the assessment log"""
        self.steps.append({
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'phase': phase,
            'description': description
        })
        print(f"  [{phase}] {description[:80]}..." if len(description) > 80 else f"  [{phase}] {description}")
    
    def add_finding(self, severity: str, title: str, description: str, recommendation: str = ""):
        """Add a security finding"""
        self.findings.append({
            'severity': severity,
            'title': title,
            'description': description,
            'recommendation': recommendation
        })
    
    def set_flag(self, flag_type: str, flag_value: str):
        """Record a captured flag"""
        if flag_type in ['user', 'root']:
            self.flags[flag_type] = flag_value
    
    def save_report(self, filename: str):
        """Save the report to a markdown file"""
        report = self._generate_markdown_report()
        
        with open(filename, 'w') as f:
            f.write(report)
        
        print(f"[*] Report saved to {filename}")
    
    def _generate_markdown_report(self) -> str:
        """Generate a comprehensive markdown report"""
        report = []
        
        # Title and header
        report.append("# Hack The Box Penetration Test Report")
        report.append("")
        report.append(f"**Target IP:** {self.target_ip}")
        report.append(f"**Assessment Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append("")
        report.append("---")
        report.append("")
        
        # Executive Summary
        report.append("## Executive Summary")
        report.append("")
        report.append("This report documents the penetration testing activities performed against the target system.")
        report.append("")
        
        # Summary statistics
        user_flag_status = "✓ Captured" if self.flags['user'] else "✗ Not Captured"
        root_flag_status = "✓ Captured" if self.flags['root'] else "✗ Not Captured"
        
        report.append("### Objectives Status")
        report.append("")
        report.append(f"| Objective | Status |")
        report.append(f"|-----------|--------|")
        report.append(f"| User Flag | {user_flag_status} |")
        report.append(f"| Root Flag | {root_flag_status} |")
        report.append("")
        
        # Finding summary
        if self.findings:
            report.append("### Findings Summary")
            report.append("")
            critical = len([f for f in self.findings if f['severity'] == 'Critical'])
            high = len([f for f in self.findings if f['severity'] == 'High'])
            medium = len([f for f in self.findings if f['severity'] == 'Medium'])
            low = len([f for f in self.findings if f['severity'] == 'Low'])
            info = len([f for f in self.findings if f['severity'] == 'Informational'])
            
            report.append(f"| Severity | Count |")
            report.append(f"|----------|-------|")
            report.append(f"| Critical | {critical} |")
            report.append(f"| High | {high} |")
            report.append(f"| Medium | {medium} |")
            report.append(f"| Low | {low} |")
            report.append(f"| Informational | {info} |")
            report.append("")
        
        # Detailed Findings
        if self.findings:
            report.append("## Detailed Findings")
            report.append("")
            
            for i, finding in enumerate(self.findings, 1):
                report.append(f"### Finding {i}: {finding['title']}")
                report.append("")
                report.append(f"**Severity:** {finding['severity']}")
                report.append("")
                report.append(f"**Description:**")
                report.append("")
                report.append(finding['description'])
                report.append("")
                
                if finding['recommendation']:
                    report.append(f"**Recommendation:**")
                    report.append("")
                    report.append(finding['recommendation'])
                    report.append("")
                
                report.append("---")
                report.append("")
        
        # Step-by-step methodology
        report.append("## Step-by-Step Methodology")
        report.append("")
        report.append("The following steps were performed during the assessment:")
        report.append("")
        
        current_phase = ""
        for step in self.steps:
            if step['phase'] != current_phase:
                current_phase = step['phase']
                report.append(f"### {current_phase}")
                report.append("")
            
            report.append(f"**{step['timestamp']}** - {step['description']}")
            report.append("")
        
        # Flags Section
        report.append("## Captured Flags")
        report.append("")
        
        if self.flags['user']:
            report.append("### User Flag")
            report.append("")
            report.append(f"```\n{self.flags['user']}\n```")
            report.append("")
        else:
            report.append("### User Flag")
            report.append("")
            report.append("*Not captured*")
            report.append("")
        
        if self.flags['root']:
            report.append("### Root Flag")
            report.append("")
            report.append(f"```\n{self.flags['root']}\n```")
            report.append("")
        else:
            report.append("### Root Flag")
            report.append("")
            report.append("*Not captured*")
            report.append("")
        
        # Tools Used
        report.append("## Tools Used")
        report.append("")
        report.append("The following tools were utilized during this assessment:")
        report.append("")
        report.append("- Nmap - Network scanning and service enumeration")
        report.append("- Curl - HTTP/FTP requests and file transfers")
        report.append("- SMBClient - SMB share enumeration")
        report.append("- Nikto - Web server vulnerability scanning")
        report.append("- SNMPWalk - SNMP enumeration")
        report.append("- Custom Python scripts for automation")
        report.append("")
        
        # Conclusion
        report.append("## Conclusion")
        report.append("")
        report.append("This assessment demonstrated various security vulnerabilities that could be exploited ")
        report.append("to gain unauthorized access to the target system. It is recommended to address the ")
        report.append("identified findings in order of severity to improve the security posture.")
        report.append("")
        
        # Footer
        report.append("---")
        report.append("")
        report.append("*Report generated by HTB AI Agent*")
        
        return '\n'.join(report)
    
    def generate_json_report(self, filename: str) -> str:
        """Generate a JSON format report"""
        import json
        
        report_data = {
            'target_ip': self.target_ip,
            'assessment_date': datetime.now().isoformat(),
            'flags': self.flags,
            'findings': self.findings,
            'steps': self.steps
        }
        
        with open(filename, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        return filename