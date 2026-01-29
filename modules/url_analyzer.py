"""
PhishGuard URL Analyzer Module
Analyzes URL structure for phishing indicators
"""

import re
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Tuple
from .utils import PhishGuardUtils


class URLAnalyzer:
    """Analyzes URL structure and patterns for phishing detection"""
    
    def __init__(self):
        self.utils = PhishGuardUtils()
        self.risk_score = 0
        self.findings = []
        
    def analyze(self, url: str) -> Dict:
        """
        Perform comprehensive URL analysis
        
        Args:
            url: The URL to analyze
            
        Returns:
            Dictionary containing analysis results
        """
        self.risk_score = 0
        self.findings = []
        
        # Normalize URL
        normalized_url = PhishGuardUtils.normalize_url(url)
        url_parts = PhishGuardUtils.get_url_parts(normalized_url)
        domain = PhishGuardUtils.extract_domain(normalized_url)
        
        results = {
            'original_url': url,
            'normalized_url': normalized_url,
            'domain': domain,
            'url_parts': url_parts
        }
        
        # Run all checks
        results['length_analysis'] = self._analyze_length(normalized_url, domain)
        results['https_check'] = self._check_https(url_parts.get('scheme', ''))
        results['ip_check'] = self._check_ip_address(domain)
        results['subdomain_analysis'] = self._analyze_subdomains(domain)
        results['special_chars'] = self._analyze_special_characters(normalized_url)
        results['path_analysis'] = self._analyze_path(url_parts.get('path', ''))
        results['query_analysis'] = self._analyze_query_params(url_parts.get('query_params', {}))
        results['redirect_check'] = self._check_redirects(normalized_url)
        results['homograph_check'] = self._check_homograph_attack(domain)
        results['entropy_analysis'] = self._analyze_entropy(domain)
        results['tld_analysis'] = self._analyze_tld(domain)
        
        # Calculate final risk
        results['risk_score'] = min(self.risk_score, 100)
        results['findings'] = self.findings
        
        return results
    
    def _analyze_length(self, url: str, domain: str) -> Dict:
        """Analyze URL and domain length"""
        url_length = len(url)
        domain_length = len(domain)
        
        result = {
            'url_length': url_length,
            'domain_length': domain_length,
            'suspicious': False,
            'reason': None
        }
        
        # Phishing URLs tend to be longer
        if url_length > 75:
            self.risk_score += 15
            result['suspicious'] = True
            result['reason'] = f'URL length ({url_length}) exceeds safe threshold'
            self.findings.append(f'Unusually long URL ({url_length} characters)')
        elif url_length > 54:
            self.risk_score += 8
            result['suspicious'] = True
            result['reason'] = f'URL length ({url_length}) is moderately suspicious'
            
        if domain_length > 30:
            self.risk_score += 10
            result['suspicious'] = True
            self.findings.append(f'Unusually long domain ({domain_length} characters)')
            
        return result
    
    def _check_https(self, scheme: str) -> Dict:
        """Check HTTPS status"""
        is_https = scheme.lower() == 'https'
        
        result = {
            'is_https': is_https,
            'suspicious': False,
            'reason': None
        }
        
        if not is_https:
            self.risk_score += 10
            result['suspicious'] = True
            result['reason'] = 'Site does not use HTTPS encryption'
            self.findings.append('Missing HTTPS - data transmission is not encrypted')
            
        return result
    
    def _check_ip_address(self, domain: str) -> Dict:
        """Check if URL uses IP address instead of domain"""
        is_ip = PhishGuardUtils.is_ip_address(domain)
        
        result = {
            'is_ip_address': is_ip,
            'suspicious': is_ip,
            'reason': None
        }
        
        if is_ip:
            self.risk_score += 25
            result['reason'] = 'URL uses IP address instead of domain name'
            self.findings.append('IP address used instead of domain - highly suspicious')
            
        return result
    
    def _analyze_subdomains(self, domain: str) -> Dict:
        """Analyze subdomain structure"""
        parts = domain.split('.')
        subdomain_count = len(parts) - 2 if len(parts) > 2 else 0
        
        result = {
            'subdomain_count': subdomain_count,
            'subdomains': parts[:-2] if subdomain_count > 0 else [],
            'suspicious': False,
            'reason': None
        }
        
        # Multiple subdomains are suspicious
        if subdomain_count >= 3:
            self.risk_score += 20
            result['suspicious'] = True
            result['reason'] = f'Excessive subdomains ({subdomain_count})'
            self.findings.append(f'Multiple subdomains detected ({subdomain_count}) - often used to obscure real domain')
        elif subdomain_count >= 2:
            self.risk_score += 10
            result['suspicious'] = True
            
        # Check for brand names in subdomains
        if subdomain_count > 0:
            brands = PhishGuardUtils.find_brand_impersonation('.'.join(parts[:-2]))
            if brands:
                self.risk_score += 25
                result['suspicious'] = True
                result['brand_in_subdomain'] = brands
                self.findings.append(f'Brand name(s) detected in subdomain: {", ".join(brands)}')
                
        return result
    
    def _analyze_special_characters(self, url: str) -> Dict:
        """Analyze special characters in URL"""
        char_counts = PhishGuardUtils.count_special_chars(url)
        
        result = {
            'char_counts': char_counts,
            'suspicious': False,
            'reasons': []
        }
        
        # Check for @ symbol (often used in URL obfuscation)
        if char_counts['at_signs'] > 0:
            self.risk_score += 30
            result['suspicious'] = True
            result['reasons'].append('Contains @ symbol - potential URL obfuscation')
            self.findings.append('URL contains @ symbol - this can be used to deceive users')
            
        # Multiple hyphens
        if char_counts['hyphens'] > 3:
            self.risk_score += 10
            result['suspicious'] = True
            result['reasons'].append(f'Multiple hyphens ({char_counts["hyphens"]})')
            self.findings.append(f'Excessive hyphens in URL ({char_counts["hyphens"]})')
            
        # Multiple dots
        if char_counts['dots'] > 5:
            self.risk_score += 8
            result['suspicious'] = True
            result['reasons'].append(f'Multiple dots ({char_counts["dots"]})')
            
        return result
    
    def _analyze_path(self, path: str) -> Dict:
        """Analyze URL path"""
        result = {
            'path': path,
            'path_length': len(path),
            'depth': path.count('/'),
            'suspicious': False,
            'reasons': []
        }
        
        # Deep path structure
        if result['depth'] > 5:
            self.risk_score += 8
            result['suspicious'] = True
            result['reasons'].append(f'Deep path structure ({result["depth"]} levels)')
            
        # Check for suspicious file extensions
        suspicious_extensions = ['.exe', '.scr', '.bat', '.cmd', '.msi', '.jar', '.vbs', '.ps1']
        for ext in suspicious_extensions:
            if path.lower().endswith(ext):
                self.risk_score += 20
                result['suspicious'] = True
                result['reasons'].append(f'Suspicious file extension: {ext}')
                self.findings.append(f'URL points to potentially dangerous file type: {ext}')
                
        # Check for double extensions
        if re.search(r'\.\w+\.\w+$', path):
            self.risk_score += 15
            result['suspicious'] = True
            result['reasons'].append('Double file extension detected')
            self.findings.append('Double file extension detected - common malware technique')
            
        return result
    
    def _analyze_query_params(self, params: Dict) -> Dict:
        """Analyze query parameters"""
        result = {
            'param_count': len(params),
            'params': list(params.keys()),
            'suspicious': False,
            'reasons': []
        }
        
        # Many query parameters
        if len(params) > 5:
            self.risk_score += 5
            result['suspicious'] = True
            result['reasons'].append(f'Many query parameters ({len(params)})')
            
        # Check for suspicious parameter names
        suspicious_params = ['redirect', 'url', 'link', 'goto', 'return', 'returnurl', 
                          'callback', 'next', 'target', 'dest', 'destination']
        
        for param in params.keys():
            if param.lower() in suspicious_params:
                self.risk_score += 10
                result['suspicious'] = True
                result['reasons'].append(f'Suspicious redirect parameter: {param}')
                
        # Check for encoded URLs in parameters
        for param, values in params.items():
            for value in values:
                if re.search(r'https?%3A|%2F%2F', value, re.IGNORECASE):
                    self.risk_score += 15
                    result['suspicious'] = True
                    result['reasons'].append(f'Encoded URL in parameter: {param}')
                    self.findings.append('URL contains encoded redirect - potential phishing')
                    
        return result
    
    def _check_redirects(self, url: str) -> Dict:
        """Check for redirect patterns in URL"""
        result = {
            'has_redirect': False,
            'redirect_urls': [],
            'suspicious': False
        }
        
        # Check for URL in URL
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        matches = re.findall(url_pattern, url)
        
        if len(matches) > 1:
            self.risk_score += 20
            result['has_redirect'] = True
            result['redirect_urls'] = matches[1:]
            result['suspicious'] = True
            self.findings.append('Multiple URLs detected - possible redirect chain')
            
        return result
    
    def _check_homograph_attack(self, domain: str) -> Dict:
        """Check for homograph/punycode attacks"""
        result = {
            'has_punycode': False,
            'has_lookalike_chars': False,
            'suspicious': False,
            'reason': None
        }
        
        # Check for punycode (xn--)
        if 'xn--' in domain.lower():
            self.risk_score += 25
            result['has_punycode'] = True
            result['suspicious'] = True
            result['reason'] = 'Punycode detected - possible homograph attack'
            self.findings.append('Punycode domain detected - may be impersonating another site')
            
        # Check for lookalike characters
        lookalikes = {
            '0': 'o', '1': 'l', '5': 's', '8': 'b',
            'rn': 'm', 'vv': 'w', 'cl': 'd', 'nn': 'm'
        }
        
        domain_lower = domain.lower()
        for fake, real in lookalikes.items():
            if fake in domain_lower:
                # Check if it might be impersonating a brand
                test_domain = domain_lower.replace(fake, real)
                brands = PhishGuardUtils.find_brand_impersonation(test_domain)
                if brands:
                    self.risk_score += 20
                    result['has_lookalike_chars'] = True
                    result['suspicious'] = True
                    result['reason'] = f'Possible character substitution attack targeting: {", ".join(brands)}'
                    self.findings.append(f'Lookalike characters detected - may be impersonating: {", ".join(brands)}')
                    break
                    
        return result
    
    def _analyze_entropy(self, domain: str) -> Dict:
        """Analyze domain entropy (randomness)"""
        entropy = PhishGuardUtils.calculate_entropy(domain.replace('.', ''))
        
        result = {
            'entropy': round(entropy, 2),
            'suspicious': False,
            'reason': None
        }
        
        # High entropy suggests randomly generated domain
        if entropy > 4.0:
            self.risk_score += 15
            result['suspicious'] = True
            result['reason'] = f'High domain entropy ({entropy:.2f}) suggests random generation'
            self.findings.append('Domain appears randomly generated - common in phishing')
            
        return result
    
    def _analyze_tld(self, domain: str) -> Dict:
        """Analyze top-level domain"""
        is_suspicious, tld = PhishGuardUtils.check_suspicious_tld(domain)
        
        result = {
            'tld': domain.split('.')[-1] if '.' in domain else '',
            'is_suspicious': is_suspicious,
            'reason': None
        }
        
        if is_suspicious:
            self.risk_score += 12
            result['reason'] = f'Suspicious TLD: {tld}'
            self.findings.append(f'Uses suspicious top-level domain: {tld}')
            
        return result
    
    def get_risk_level(self, risk_score: int) -> str:
        """Convert risk score to risk level"""
        if risk_score >= 60:
            return 'HIGH'
        elif risk_score >= 30:
            return 'MEDIUM'
        elif risk_score >= 15:
            return 'LOW'
        return 'MINIMAL'
