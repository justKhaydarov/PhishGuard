"""
PhishGuard Domain Checker Module
Checks domain age, WHOIS info, and SSL certificates
"""

import socket
import ssl
import re
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple
from .utils import PhishGuardUtils

# Try to import whois - it's optional
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


class DomainChecker:
    """Checks domain registration, age, and SSL certificate information"""
    
    def __init__(self):
        self.risk_score = 0
        self.findings = []
        
    def check(self, domain: str) -> Dict:
        """
        Perform comprehensive domain checks
        
        Args:
            domain: Domain name to check
            
        Returns:
            Dictionary containing check results
        """
        self.risk_score = 0
        self.findings = []
        
        # Clean domain
        domain = PhishGuardUtils.extract_domain(domain)
        
        results = {
            'domain': domain,
            'whois_available': WHOIS_AVAILABLE
        }
        
        # DNS resolution check
        results['dns_check'] = self._check_dns(domain)
        
        # WHOIS check (if available)
        if WHOIS_AVAILABLE:
            results['whois_info'] = self._check_whois(domain)
        else:
            results['whois_info'] = {
                'available': False,
                'reason': 'python-whois library not installed'
            }
            
        # SSL certificate check
        results['ssl_info'] = self._check_ssl_certificate(domain)
        
        # Domain reputation indicators
        results['reputation_indicators'] = self._analyze_domain_reputation(domain)
        
        results['risk_score'] = min(self.risk_score, 100)
        results['findings'] = self.findings
        
        return results
    
    def _check_dns(self, domain: str) -> Dict:
        """Check if domain resolves via DNS"""
        result = {
            'resolves': False,
            'ip_address': None,
            'suspicious': False,
            'reason': None
        }
        
        try:
            ip = socket.gethostbyname(domain)
            result['resolves'] = True
            result['ip_address'] = ip
            
            # Check for private/local IP addresses (suspicious for web URLs)
            private_patterns = [
                r'^10\.',
                r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
                r'^192\.168\.',
                r'^127\.',
                r'^0\.',
                r'^169\.254\.'
            ]
            
            for pattern in private_patterns:
                if re.match(pattern, ip):
                    self.risk_score += 20
                    result['suspicious'] = True
                    result['reason'] = f'Domain resolves to private IP: {ip}'
                    self.findings.append(f'Domain resolves to private/local IP address: {ip}')
                    break
                    
        except socket.gaierror:
            result['reason'] = 'Domain does not resolve'
            # Not resolving could indicate recently taken down phishing site
            self.risk_score += 5
            self.findings.append('Domain does not resolve via DNS')
            
        except Exception as e:
            result['reason'] = f'DNS check failed: {str(e)}'
            
        return result
    
    def _check_whois(self, domain: str) -> Dict:
        """Check WHOIS information for domain"""
        result = {
            'available': False,
            'creation_date': None,
            'expiration_date': None,
            'registrar': None,
            'domain_age_days': None,
            'suspicious': False,
            'reasons': []
        }
        
        try:
            w = whois.whois(domain)
            result['available'] = True
            
            # Get creation date
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                result['creation_date'] = creation_date.strftime('%Y-%m-%d') if hasattr(creation_date, 'strftime') else str(creation_date)
                
                # Calculate domain age
                if isinstance(creation_date, datetime):
                    age = (datetime.now() - creation_date).days
                    result['domain_age_days'] = age
                    
                    # Very new domains are suspicious
                    if age < 30:
                        self.risk_score += 25
                        result['suspicious'] = True
                        result['reasons'].append(f'Domain is very new ({age} days old)')
                        self.findings.append(f'Domain was registered only {age} days ago - highly suspicious')
                    elif age < 90:
                        self.risk_score += 15
                        result['suspicious'] = True
                        result['reasons'].append(f'Domain is relatively new ({age} days old)')
                        self.findings.append(f'Domain is relatively new ({age} days old)')
                    elif age < 365:
                        self.risk_score += 5
                        result['reasons'].append(f'Domain is less than a year old ({age} days)')
                        
            # Get expiration date
            expiration_date = w.expiration_date
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]
            if expiration_date:
                result['expiration_date'] = expiration_date.strftime('%Y-%m-%d') if hasattr(expiration_date, 'strftime') else str(expiration_date)
                
                # Check if domain expires soon (phishing domains often have short registration)
                if isinstance(expiration_date, datetime):
                    days_until_expiry = (expiration_date - datetime.now()).days
                    if days_until_expiry < 30:
                        self.risk_score += 10
                        result['suspicious'] = True
                        result['reasons'].append(f'Domain expires soon ({days_until_expiry} days)')
                        
            # Get registrar
            result['registrar'] = w.registrar
            
            # Check for privacy protection (common with phishing)
            if w.name and isinstance(w.name, str):
                privacy_indicators = ['privacy', 'protected', 'redacted', 'whoisguard', 'domains by proxy']
                if any(ind in w.name.lower() for ind in privacy_indicators):
                    self.risk_score += 5
                    result['reasons'].append('WHOIS privacy protection enabled')
                    
        except Exception as e:
            result['reason'] = f'WHOIS lookup failed: {str(e)}'
            # Failed WHOIS could indicate problematic domain
            self.risk_score += 5
            
        return result
    
    def _check_ssl_certificate(self, domain: str) -> Dict:
        """Check SSL certificate information"""
        result = {
            'has_ssl': False,
            'issuer': None,
            'subject': None,
            'not_before': None,
            'not_after': None,
            'days_until_expiry': None,
            'suspicious': False,
            'reasons': []
        }
        
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    result['has_ssl'] = True
                    
                    # Get issuer
                    issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                    result['issuer'] = issuer_dict.get('organizationName', 'Unknown')
                    
                    # Get subject
                    subject_dict = dict(x[0] for x in cert.get('subject', []))
                    result['subject'] = subject_dict.get('commonName', 'Unknown')
                    
                    # Get validity dates
                    not_before = cert.get('notBefore')
                    not_after = cert.get('notAfter')
                    
                    if not_before:
                        result['not_before'] = not_before
                    if not_after:
                        result['not_after'] = not_after
                        # Parse and check expiry
                        try:
                            expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            days_until = (expiry - datetime.now()).days
                            result['days_until_expiry'] = days_until
                            
                            if days_until < 7:
                                self.risk_score += 10
                                result['suspicious'] = True
                                result['reasons'].append(f'SSL certificate expires very soon ({days_until} days)')
                        except:
                            pass
                            
                    # Check for self-signed certificates
                    if result['issuer'] == result['subject']:
                        self.risk_score += 15
                        result['suspicious'] = True
                        result['reasons'].append('Self-signed certificate detected')
                        self.findings.append('Self-signed SSL certificate - not trusted by browsers')
                        
                    # Check for free certificate providers (not inherently bad, but worth noting)
                    free_ca = ["let's encrypt", "zerossl", "cloudflare"]
                    if result['issuer'] and any(ca in result['issuer'].lower() for ca in free_ca):
                        result['reasons'].append(f'Uses free SSL certificate from {result["issuer"]}')
                        
        except ssl.SSLError as e:
            result['reason'] = f'SSL error: {str(e)}'
            self.risk_score += 15
            result['suspicious'] = True
            self.findings.append('SSL certificate error - connection not secure')
            
        except socket.timeout:
            result['reason'] = 'Connection timed out'
            
        except socket.error as e:
            result['reason'] = f'Connection failed: {str(e)}'
            
        except Exception as e:
            result['reason'] = f'SSL check failed: {str(e)}'
            
        return result
    
    def _analyze_domain_reputation(self, domain: str) -> Dict:
        """Analyze domain for reputation indicators"""
        result = {
            'brand_impersonation': [],
            'suspicious_patterns': [],
            'risk_indicators': []
        }
        
        # Check for brand impersonation
        brands = PhishGuardUtils.find_brand_impersonation(domain)
        if brands:
            # Check if it's the actual brand domain
            legitimate_domains = {
                'paypal': ['paypal.com'],
                'google': ['google.com', 'google.co'],
                'amazon': ['amazon.com', 'amazon.co'],
                'microsoft': ['microsoft.com', 'live.com', 'outlook.com'],
                'apple': ['apple.com', 'icloud.com'],
                'facebook': ['facebook.com', 'fb.com'],
                'netflix': ['netflix.com']
            }
            
            for brand in brands:
                is_legitimate = False
                if brand in legitimate_domains:
                    for legit_domain in legitimate_domains[brand]:
                        if domain == legit_domain or domain.endswith('.' + legit_domain):
                            is_legitimate = True
                            break
                            
                if not is_legitimate:
                    self.risk_score += 20
                    result['brand_impersonation'].append(brand)
                    self.findings.append(f'Potential {brand.upper()} impersonation detected')
                    
        # Check for suspicious domain patterns
        suspicious_patterns = [
            (r'login|signin|account|verify|secure|update|confirm', 'Authentication-related keywords'),
            (r'bank|credit|payment|billing', 'Financial keywords'),
            (r'support|help|service|customer', 'Support impersonation keywords'),
            (r'[0-9]{5,}', 'Long number sequences')
        ]
        
        for pattern, description in suspicious_patterns:
            if re.search(pattern, domain, re.IGNORECASE):
                result['suspicious_patterns'].append(description)
                
        if result['suspicious_patterns']:
            self.risk_score += 5 * len(result['suspicious_patterns'])
            
        return result
    
    def get_domain_age_assessment(self, age_days: Optional[int]) -> str:
        """Get human-readable domain age assessment"""
        if age_days is None:
            return 'Unknown'
        elif age_days < 30:
            return 'Very New (High Risk)'
        elif age_days < 90:
            return 'New (Elevated Risk)'
        elif age_days < 365:
            return 'Less than 1 year'
        elif age_days < 730:
            return '1-2 years'
        else:
            return f'{age_days // 365} years (Established)'
