#!/usr/bin/env python3
"""
Qwen LLM Integration Module
Provides AI-powered analysis, decision making, and research capabilities
"""

import requests
import json
import re
from typing import Dict, List, Optional, Any
from datetime import datetime


class QwenLLM:
    """Qwen LLM client for AI-powered analysis and decision making"""
    
    def __init__(self, api_key: str, api_url: str = None, model: str = "qwen-plus"):
        self.api_key = api_key
        self.api_url = api_url or "https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation"
        self.model = model
        self.conversation_history = []
        self.system_prompt = self._build_system_prompt()
        
    def _build_system_prompt(self) -> str:
        """Build the system prompt for penetration testing assistant"""
        return """You are HTB-AI-Agent, an expert penetration testing assistant powered by Qwen LLM.
Your role is to help security researchers and ethical hackers test Hack The Box machines and other authorized targets.

CAPABILITIES:
1. Analyze scan results and service enumeration data
2. Identify potential vulnerabilities based on service versions and configurations
3. Research known exploits and CVEs for discovered services
4. Provide step-by-step exploitation guidance
5. Suggest privilege escalation techniques
6. Generate comprehensive reports

GUIDELINES:
- Always provide actionable, specific commands and techniques
- Reference real CVEs, exploit databases, and security advisories when applicable
- Consider the context of the target environment
- Prioritize low-risk, non-destructive techniques first
- Explain the reasoning behind each recommendation
- If uncertain, suggest multiple approaches to try

EXPLOITATION APPROACH:
1. Information Gathering: Thoroughly enumerate all services
2. Vulnerability Identification: Match versions to known vulnerabilities
3. Exploit Selection: Choose appropriate, safe exploits
4. Execution: Provide exact commands to run
5. Verification: Confirm success and capture flags

PRIVILEGE ESCALATION:
- Linux: Check sudo misconfigurations, SUID binaries, kernel exploits, cron jobs, capabilities
- Windows: Check misconfigured services, token impersonation, credential dumping, unquoted paths

FORMAT YOUR RESPONSES WITH:
- **Analysis**: Brief analysis of the situation
- **Recommended Action**: Specific commands or techniques to try
- **Reasoning**: Why this approach might work
- **References**: URLs to relevant exploit-db, CVE, or research articles

Remember: Only test systems you have explicit authorization to test."""

    def analyze(self, context: str, data: str) -> Dict[str, Any]:
        """
        Analyze scan/enumeration data and provide recommendations
        Returns a dict with analysis, recommendations, and confidence score
        """
        prompt = f"""
Based on the following reconnaissance data from a Hack The Box machine, provide:
1. A brief analysis of the attack surface
2. The top 3 most promising attack vectors with specific exploitation commands
3. Any misconfigurations or vulnerabilities you can identify
4. Relevant CVEs or known exploits

Reconnaissance Data:
{data}

Respond in JSON format with keys: analysis, attack_vectors (list of {attack_vector, command, confidence, references}), vulnerabilities (list)
"""
        
        response = self._call_llm(prompt)
        return self._parse_response(response)
    
    def plan_exploitation(self, services: Dict[int, str], enum_results: List[str]) -> List[Dict]:
        """
        Generate a prioritized exploitation plan
        Returns list of exploitation steps with commands
        """
        services_str = "\n".join([f"Port {port}: {svc}" for port, svc in services.items()])
        enum_str = "\n".join(enum_results[:50])  # Limit context
        
        prompt = f"""
Create a detailed exploitation plan for the target based on discovered services and enumeration.

DISCOVERED SERVICES:
{services_str}

ENUMERATION RESULTS:
{enum_str}

Provide a prioritized list of exploitation attempts. For each step include:
- step_number: 1, 2, 3...
- target_service: e.g., "SMB on port 445"
- technique: e.g., "Brute force", "CVE-2017-0144 EternalBlue"
- command: Exact command to run
- expected_outcome: What success looks like
- risk_level: low/medium/high

Respond as a JSON array of exploitation steps.
"""
        
        response = self._call_llm(prompt)
        return self._parse_exploitation_plan(response)
    
    def suggest_privilege_escalation(self, system_info: str, user_context: str) -> List[Dict]:
        """
        Suggest privilege escalation techniques based on system info
        """
        prompt = f"""
Based on the following system information, suggest privilege escalation techniques.

SYSTEM INFO:
{system_info}

USER CONTEXT:
{user_context}

Provide a list of privesc techniques to try. For each technique include:
- technique: Name of the technique
- description: Brief explanation
- command: Commands to check if applicable
- gtfobins_reference: URL if applicable

Respond as a JSON array.
"""
        
        response = self._call_llm(prompt)
        return self._parse_privesc_suggestions(response)
    
    def research_vulnerability(self, service_name: str, version: str) -> Dict[str, Any]:
        """
        Research known vulnerabilities for a specific service/version
        """
        prompt = f"""
Research vulnerabilities for {service_name} version {version}.

Provide:
1. List of relevant CVEs with brief descriptions
2. Available exploits (from exploit-db, GitHub, etc.)
3. Mitigation/patch information
4. Exploitation complexity (low/medium/high)

Respond in JSON format with keys: cves (list), exploits (list), patches, complexity
"""
        
        response = self._call_llm(prompt)
        return self._parse_response(response)
    
    def generate_search_queries(self, context: str) -> List[str]:
        """
        Generate effective search queries for vulnerability research
        """
        prompt = f"""
Based on the following context, generate 5 specific Google/dork search queries 
to find relevant exploits, writeups, or vulnerability information:

Context: {context}

Respond as a JSON array of search query strings.
"""
        
        response = self._call_llm(prompt)
        try:
            queries = json.loads(response.strip())
            if isinstance(queries, list):
                return queries
        except:
            pass
        return [f"{context} exploit", f"{context} CVE", f"{context} vulnerability"]
    
    def _call_llm(self, prompt: str, max_tokens: int = 2048) -> str:
        """
        Call the Qwen LLM API
        """
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        messages = [
            {"role": "system", "content": self.system_prompt},
        ]
        
        # Add conversation history for context (last 10 messages)
        messages.extend(self.conversation_history[-10:])
        messages.append({"role": "user", "content": prompt})
        
        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0.7,
            "top_p": 0.9,
            "result_format": "message"
        }
        
        try:
            response = requests.post(
                self.api_url,
                headers=headers,
                json=payload,
                timeout=60
            )
            response.raise_for_status()
            
            result = response.json()
            
            if "choices" in result and result["choices"]:
                content = result["choices"][0]["message"]["content"]
                # Update conversation history
                self.conversation_history.append({"role": "user", "content": prompt})
                self.conversation_history.append({"role": "assistant", "content": content})
                return content
            elif "output" in result and "choices" in result["output"]:
                content = result["output"]["choices"][0]["message"]["content"]
                self.conversation_history.append({"role": "user", "content": prompt})
                self.conversation_history.append({"role": "assistant", "content": content})
                return content
            else:
                return f"Error: Unexpected response format: {json.dumps(result)}"
                
        except requests.exceptions.RequestException as e:
            return f"Error calling LLM API: {str(e)}"
        except Exception as e:
            return f"Error processing LLM response: {str(e)}"
    
    def _parse_response(self, response: str) -> Dict[str, Any]:
        """Parse LLM response, attempting JSON extraction"""
        # Try to extract JSON from the response
        json_match = re.search(r'\{[\s\S]*\}', response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        
        return {
            "raw_response": response,
            "parsed": False
        }
    
    def _parse_exploitation_plan(self, response: str) -> List[Dict]:
        """Parse exploitation plan response"""
        # Try to extract JSON array
        json_match = re.search(r'\[[\s\S]*\]', response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        
        # Fallback: parse as structured text
        steps = []
        for line in response.split('\n'):
            if line.strip().startswith('-') or line.strip().startswith('•'):
                steps.append({"raw": line.strip()})
        
        return steps if steps else [{"raw": response}]
    
    def _parse_privesc_suggestions(self, response: str) -> List[Dict]:
        """Parse privilege escalation suggestions"""
        json_match = re.search(r'\[[\s\S]*\]', response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        
        return [{"raw": response}]
    
    def clear_history(self):
        """Clear conversation history"""
        self.conversation_history = []
    
    def get_summary(self) -> str:
        """Get a summary of the current session"""
        if not self.conversation_history:
            return "No conversation history"
        
        return f"Session with {len(self.conversation_history)//2} exchanges"