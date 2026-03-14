#!/usr/bin/env python3
"""
Researcher Module
Web scraping and vulnerability research capabilities
"""

import requests
import re
import json
from typing import Dict, List, Optional, Any
from bs4 import BeautifulSoup
from urllib.parse import quote_plus, urlparse
import time


class WebResearcher:
    """Research vulnerabilities, exploits, and writeups from the web"""
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.search_history = []
        self.cached_results = {}
    
    def search_google(self, query: str, num_results: int = 10) -> List[Dict[str, str]]:
        """
        Perform Google search (using HTML scraping approach)
        Note: For production use, consider using Google Custom Search API
        """
        results = []
        search_url = f"https://www.google.com/search?q={quote_plus(query)}&num={num_results}"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                # Find search results
                for result in soup.select('div.g')[:num_results]:
                    title_elem = result.select_one('h3')
                    url_elem = result.select_one('a')
                    snippet_elem = result.select_one('.VwiC3b')
                    
                    if title_elem and url_elem:
                        title = title_elem.get_text()
                        url = url_elem.get('href', '')
                        snippet = snippet_elem.get_text() if snippet_elem else ''
                        
                        # Filter out Google internal links
                        if not url.startswith('/search') and 'google.com' not in url:
                            results.append({
                                'title': title,
                                'url': url,
                                'snippet': snippet[:200] if snippet else ''
                            })
        except Exception as e:
            if self.verbose:
                print(f"[!] Google search error: {e}")
        
        self.search_history.append({
            'query': query,
            'results_count': len(results),
            'source': 'google'
        })
        
        return results
    
    def search_exploitdb(self, query: str) -> List[Dict[str, Any]]:
        """
        Search Exploit Database
        """
        results = []
        search_url = f"https://www.exploit-db.com/search?q={quote_plus(query)}"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for row in soup.select('table tr')[1:11]:  # Skip header, get first 10
                    cells = row.select('td')
                    if len(cells) >= 5:
                        link_elem = cells[1].select_one('a')
                        if link_elem:
                            results.append({
                                'title': cells[1].get_text(strip=True),
                                'url': f"https://www.exploit-db.com{link_elem.get('href')}",
                                'date': cells[2].get_text(strip=True),
                                'type': cells[3].get_text(strip=True),
                                'platform': cells[4].get_text(strip=True)
                            })
        except Exception as e:
            if self.verbose:
                print(f"[!] Exploit-DB search error: {e}")
        
        self.search_history.append({
            'query': query,
            'results_count': len(results),
            'source': 'exploit-db'
        })
        
        return results
    
    def search_github(self, query: str) -> List[Dict[str, str]]:
        """
        Search GitHub for exploit code
        """
        results = []
        search_url = f"https://github.com/search?q={quote_plus(query)}&type=repositories"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for result in soup.select('ul.repo-list li')[:10]:
                    title_elem = result.select_one('h3 a')
                    desc_elem = result.select_one('p')
                    
                    if title_elem:
                        results.append({
                            'title': result.select_one('h3').get_text(strip=True),
                            'url': f"https://github.com{title_elem.get('href')}",
                            'description': desc_elem.get_text(strip=True)[:200] if desc_elem else ''
                        })
        except Exception as e:
            if self.verbose:
                print(f"[!] GitHub search error: {e}")
        
        self.search_history.append({
            'query': query,
            'results_count': len(results),
            'source': 'github'
        })
        
        return results
    
    def search_cvedetails(self, query: str) -> List[Dict[str, Any]]:
        """
        Search CVE Details for vulnerability information
        """
        results = []
        search_url = f"https://www.cvedetails.com/search/keyword/{quote_plus(query)}"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for row in soup.select('table tr')[1:11]:
                    cells = row.select('td')
                    if len(cells) >= 3:
                        cve_link = cells[1].select_one('a') if len(cells) > 2 else None
                        if cve_link:
                            results.append({
                                'cve_id': cve_link.get_text(strip=True),
                                'url': f"https://www.cvedetails.com{cve_link.get('href')}",
                                'summary': cells[2].get_text(strip=True)[:200] if len(cells) > 2 else ''
                            })
        except Exception as e:
            if self.verbose:
                print(f"[!] CVE Details search error: {e}")
        
        self.search_history.append({
            'query': query,
            'results_count': len(results),
            'source': 'cve-details'
        })
        
        return results
    
    def fetch_page_content(self, url: str, timeout: int = 30) -> Dict[str, Any]:
        """
        Fetch and parse web page content
        """
        result = {
            'url': url,
            'success': False,
            'title': '',
            'content': '',
            'links': [],
            'error': None
        }
        
        try:
            response = self.session.get(url, timeout=timeout)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                result['success'] = True
                result['title'] = soup.title.string if soup.title else ''
                result['content'] = soup.get_text(separator=' ', strip=True)[:5000]
                
                # Extract links
                for link in soup.select('a[href]')[:50]:
                    href = link.get('href', '')
                    if href and not href.startswith('#'):
                        result['links'].append({
                            'text': link.get_text(strip=True)[:100],
                            'url': href
                        })
                        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def fetch_exploit_db_exploit(self, exploit_id: str) -> Dict[str, Any]:
        """
        Fetch a specific exploit from Exploit Database
        """
        url = f"https://www.exploit-db.com/exploits/{exploit_id}"
        return self.fetch_page_content(url)
    
    def search_offsec_blog(self, query: str) -> List[Dict[str, str]]:
        """
        Search Offensive Security blog
        """
        results = []
        search_url = f"https://www.offsec.com/blog/?s={quote_plus(query)}"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for article in soup.select('article')[:10]:
                    title_elem = article.select_one('h2 a')
                    if title_elem:
                        results.append({
                            'title': title_elem.get_text(strip=True),
                            'url': title_elem.get('href'),
                        })
        except Exception as e:
            if self.verbose:
                print(f"[!] OffSec blog search error: {e}")
        
        return results
    
    def search_hackthebox_writeups(self, query: str) -> List[Dict[str, str]]:
        """
        Search for Hack The Box writeups
        """
        results = []
        
        # Search official HTB writeups
        search_url = f"https://labs.hackthebox.com/search?query={quote_plus(query)}"
        
        try:
            response = self.session.get(search_url, timeout=30)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for item in soup.select('.machines-item')[:10]:
                    title_elem = item.select_one('h4')
                    if title_elem:
                        results.append({
                            'title': title_elem.get_text(strip=True),
                            'url': f"https://labs.hackthebox.com{item.select_one('a')['href']}",
                            'source': 'official'
                        })
        except Exception as e:
            if self.verbose:
                print(f"[!] HTB search error: {e}")
        
        return results
    
    def research_vulnerability(self, service: str, version: str = None) -> Dict[str, Any]:
        """
        Comprehensive vulnerability research for a service
        """
        query_base = f"{service}"
        if version:
            query_base += f" {version}"
        
        research_results = {
            'service': service,
            'version': version,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'exploit_db': [],
            'github': [],
            'cves': [],
            'general': [],
            'summary': ''
        }
        
        # Search Exploit Database
        print(f"[*] Searching Exploit Database for: {query_base}")
        research_results['exploit_db'] = self.search_exploitdb(f"{query_base} exploit")
        
        # Search GitHub
        print(f"[*] Searching GitHub for: {query_base}")
        research_results['github'] = self.search_github(f"{query_base} exploit")
        
        # Search CVE Details
        print(f"[*] Searching CVE Details for: {service}")
        research_results['cves'] = self.search_cvedetails(service)
        
        # Google search
        print(f"[*] Searching Google for: {query_base}")
        research_results['general'] = self.search_google(f"{query_base} exploit vulnerability writeup")[:10]
        
        # Generate summary
        research_results['summary'] = self._generate_research_summary(research_results)
        
        return research_results
    
    def _generate_research_summary(self, research: Dict) -> str:
        """Generate a summary of research findings"""
        summary_parts = []
        
        edb_count = len(research.get('exploit_db', []))
        gh_count = len(research.get('github', []))
        cve_count = len(research.get('cves', []))
        
        if edb_count > 0:
            summary_parts.append(f"Found {edb_count} exploits on Exploit-DB")
        if gh_count > 0:
            summary_parts.append(f"Found {gh_count} related repositories on GitHub")
        if cve_count > 0:
            summary_parts.append(f"Found {cve_count} CVEs on CVE Details")
        
        if not summary_parts:
            return "No specific exploits or vulnerabilities found in initial search."
        
        return ". ".join(summary_parts) + "."
    
    def search_writeups(self, machine_name: str = None, ip: str = None) -> List[Dict[str, str]]:
        """
        Search for writeups about a specific HTB machine
        """
        results = []
        query = machine_name or ip
        
        if machine_name:
            results.extend(self.search_hackthebox_writeups(machine_name))
        
        # Search 0xdf writeups (popular HTB writeup site)
        google_results = self.search_google(f"{query} hackthebox writeup 0xdf site:0xdf.gitlab.io")
        results.extend(google_results)
        
        # Search Ippsec videos
        ippsec_results = self.search_google(f"{query} hackthebox ippsec youtube")
        results.extend(ippsec_results)
        
        return results
    
    def extract_credentials_from_page(self, content: str) -> List[Dict[str, str]]:
        """
        Extract potential credentials from web page content
        """
        credentials = []
        
        # Common credential patterns
        patterns = [
            (r'password[:\s=]+["\']?([A-Za-z0-9@#$%^&!_]+)["\']?', 'password'),
            (r'passwd[:\s=]+["\']?([A-Za-z0-9@#$%^&!_]+)["\']?', 'password'),
            (r'username[:\s=]+["\']?(\w+)["\']?', 'username'),
            (r'user[:\s=]+["\']?(\w+)["\']?', 'username'),
            (r'login[:\s=]+["\']?(\w+)["\']?', 'username'),
            (r'secret[:\s=]+["\']?([A-Za-z0-9@#$%^&!_]+)["\']?', 'secret'),
            (r'api[_-]?key[:\s=]+["\']?([A-Za-z0-9_-]+)["\']?', 'api_key'),
            (r'token[:\s=]+["\']?([A-Za-z0-9_-]+)["\']?', 'token'),
        ]
        
        for pattern, cred_type in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                if len(match) > 3 and len(match) < 64:  # Filter very short/long values
                    credentials.append({
                        'type': cred_type,
                        'value': match
                    })
        
        return credentials
    
    def get_search_history(self) -> List[Dict]:
        """Get search history"""
        return self.search_history
    
    def clear_cache(self):
        """Clear cached results"""
        self.cached_results = {}