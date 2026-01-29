"""
PhishGuard Utilities Module
Common utility functions used across the project
"""

import re
import hashlib
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs, unquote


class PhishGuardUtils:
    """Utility class with common helper functions"""
    
    # Common TLDs that are often abused
    SUSPICIOUS_TLDS = [
        '.xyz', '.top', '.work', '.click', '.link', '.gq', '.ml', '.cf',
        '.tk', '.ga', '.pw', '.cc', '.club', '.info', '.biz', '.online',
        '.site', '.website', '.space', '.tech', '.loan', '.win', '.download'
    ]
    
    # Commonly impersonated brands
    TARGET_BRANDS = [
        'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix',
        'facebook', 'instagram', 'twitter', 'linkedin', 'dropbox', 'chase',
        'wellsfargo', 'bankofamerica', 'citibank', 'usbank', 'capitalone',
        'americanexpress', 'discover', 'ebay', 'walmart', 'bestbuy',
        'steam', 'origin', 'battle.net', 'playstation', 'xbox', 'nintendo',
        'spotify', 'adobe', 'office365', 'outlook', 'yahoo', 'aol',
        'icloud', 'docusign', 'salesforce', 'zoom', 'slack', 'github'
    ]
    
    @staticmethod
    def extract_domain(url: str) -> str:
        """Extract domain from URL"""
        try:
            parsed = urlparse(url if '://' in url else f'http://{url}')
            domain = parsed.netloc or parsed.path.split('/')[0]
            # Remove port if present
            domain = domain.split(':')[0]
            # Remove www. prefix
            if domain.startswith('www.'):
                domain = domain[4:]
            return domain.lower()
        except Exception:
            return ''
    
    @staticmethod
    def get_url_parts(url: str) -> Dict:
        """Parse URL into its components"""
        try:
            if '://' not in url:
                url = f'http://{url}'
            parsed = urlparse(url)
            return {
                'scheme': parsed.scheme,
                'netloc': parsed.netloc,
                'path': parsed.path,
                'params': parsed.params,
                'query': parsed.query,
                'fragment': parsed.fragment,
                'query_params': parse_qs(parsed.query)
            }
        except Exception:
            return {}
    
    @staticmethod
    def decode_url(url: str) -> str:
        """Decode URL-encoded characters"""
        try:
            decoded = unquote(url)
            # Decode multiple times for nested encoding
            while decoded != unquote(decoded):
                decoded = unquote(decoded)
            return decoded
        except Exception:
            return url
    
    @staticmethod
    def calculate_entropy(text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0
        
        import math
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in prob if p > 0)
    
    @staticmethod
    def is_ip_address(domain: str) -> bool:
        """Check if domain is an IP address"""
        # IPv4 pattern
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        # IPv6 pattern (simplified)
        ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
        
        return bool(re.match(ipv4_pattern, domain) or re.match(ipv6_pattern, domain))
    
    @staticmethod
    def count_special_chars(text: str) -> Dict[str, int]:
        """Count special characters in text"""
        special_chars = {
            'dots': text.count('.'),
            'hyphens': text.count('-'),
            'underscores': text.count('_'),
            'at_signs': text.count('@'),
            'slashes': text.count('/'),
            'question_marks': text.count('?'),
            'ampersands': text.count('&'),
            'equals': text.count('='),
            'percent': text.count('%'),
            'tildes': text.count('~')
        }
        special_chars['total'] = sum(special_chars.values())
        return special_chars
    
    @staticmethod
    def find_brand_impersonation(url: str) -> List[str]:
        """Find potential brand impersonation in URL"""
        url_lower = url.lower()
        found_brands = []
        
        for brand in PhishGuardUtils.TARGET_BRANDS:
            if brand in url_lower:
                found_brands.append(brand)
        
        return found_brands
    
    @staticmethod
    def check_suspicious_tld(domain: str) -> Tuple[bool, Optional[str]]:
        """Check if domain uses suspicious TLD"""
        domain_lower = domain.lower()
        for tld in PhishGuardUtils.SUSPICIOUS_TLDS:
            if domain_lower.endswith(tld):
                return True, tld
        return False, None
    
    @staticmethod
    def hash_url(url: str) -> str:
        """Generate SHA256 hash of URL"""
        return hashlib.sha256(url.encode()).hexdigest()
    
    @staticmethod
    def get_timestamp() -> str:
        """Get current timestamp"""
        return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    @staticmethod
    def format_verdict(classification: str, confidence: float, reasons: List[str]) -> Dict:
        """Format the final verdict"""
        return {
            'classification': classification,
            'confidence': round(confidence, 2),
            'reasons': reasons,
            'timestamp': PhishGuardUtils.get_timestamp()
        }
    
    @staticmethod
    def normalize_url(url: str) -> str:
        """Normalize URL for consistent analysis"""
        url = url.strip()
        
        # Add scheme if missing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        # Decode URL
        url = PhishGuardUtils.decode_url(url)
        
        # Remove trailing slash
        if url.endswith('/'):
            url = url[:-1]
        
        return url
