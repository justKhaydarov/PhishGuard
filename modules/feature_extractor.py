"""
PhishGuard Feature Extractor Module
Extracts features from URLs for machine learning classification
"""

import re
import math
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Tuple, Optional
import numpy as np
from .utils import PhishGuardUtils


class FeatureExtractor:
    """Extracts numerical features from URLs for ML classification"""
    
    # Feature names for reference
    FEATURE_NAMES = [
        'url_length',
        'domain_length',
        'path_length',
        'subdomain_count',
        'dot_count',
        'hyphen_count',
        'underscore_count',
        'slash_count',
        'question_mark_count',
        'equal_count',
        'at_count',
        'ampersand_count',
        'digit_count',
        'letter_count',
        'special_char_count',
        'has_ip',
        'has_https',
        'has_port',
        'has_www',
        'domain_entropy',
        'path_entropy',
        'digit_ratio',
        'letter_ratio',
        'has_suspicious_tld',
        'has_brand_name',
        'query_param_count',
        'url_depth',
        'has_double_slash',
        'has_at_sign',
        'has_hex_encoding',
        'longest_word_length',
        'avg_word_length',
        'suspicious_keyword_count',
        'shortening_service'
    ]
    
    # URL shortening services
    SHORTENING_SERVICES = [
        'bit.ly', 'goo.gl', 't.co', 'tinyurl.com', 'ow.ly', 'is.gd',
        'buff.ly', 'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'tiny.cc',
        'shorturl.at', 'cutt.ly', 'rb.gy', 'short.io', 'v.gd', 'rebrand.ly'
    ]
    
    # Suspicious keywords for URL analysis
    SUSPICIOUS_KEYWORDS = [
        'login', 'signin', 'verify', 'account', 'update', 'secure',
        'bank', 'paypal', 'password', 'confirm', 'suspend', 'billing',
        'support', 'service', 'alert', 'notification', 'validate'
    ]
    
    def __init__(self):
        pass
        
    def extract_features(self, url: str) -> Dict:
        """
        Extract all features from a URL
        
        Args:
            url: URL to extract features from
            
        Returns:
            Dictionary containing all extracted features
        """
        # Normalize URL
        normalized_url = PhishGuardUtils.normalize_url(url)
        parsed = urlparse(normalized_url)
        domain = PhishGuardUtils.extract_domain(normalized_url)
        
        features = {}
        
        # Length-based features
        features['url_length'] = len(normalized_url)
        features['domain_length'] = len(domain)
        features['path_length'] = len(parsed.path)
        
        # Count-based features
        features['subdomain_count'] = self._count_subdomains(domain)
        features['dot_count'] = normalized_url.count('.')
        features['hyphen_count'] = normalized_url.count('-')
        features['underscore_count'] = normalized_url.count('_')
        features['slash_count'] = normalized_url.count('/')
        features['question_mark_count'] = normalized_url.count('?')
        features['equal_count'] = normalized_url.count('=')
        features['at_count'] = normalized_url.count('@')
        features['ampersand_count'] = normalized_url.count('&')
        
        # Character type counts
        features['digit_count'] = sum(c.isdigit() for c in normalized_url)
        features['letter_count'] = sum(c.isalpha() for c in normalized_url)
        features['special_char_count'] = sum(not c.isalnum() for c in normalized_url)
        
        # Boolean features
        features['has_ip'] = 1 if PhishGuardUtils.is_ip_address(domain) else 0
        features['has_https'] = 1 if parsed.scheme == 'https' else 0
        features['has_port'] = 1 if ':' in parsed.netloc and not parsed.netloc.startswith('[') else 0
        features['has_www'] = 1 if domain.startswith('www.') or '.www.' in domain else 0
        
        # Entropy features
        features['domain_entropy'] = PhishGuardUtils.calculate_entropy(domain.replace('.', ''))
        features['path_entropy'] = PhishGuardUtils.calculate_entropy(parsed.path)
        
        # Ratio features
        url_len = max(len(normalized_url), 1)
        features['digit_ratio'] = features['digit_count'] / url_len
        features['letter_ratio'] = features['letter_count'] / url_len
        
        # Categorical features (converted to binary)
        is_suspicious_tld, _ = PhishGuardUtils.check_suspicious_tld(domain)
        features['has_suspicious_tld'] = 1 if is_suspicious_tld else 0
        
        brands = PhishGuardUtils.find_brand_impersonation(domain)
        features['has_brand_name'] = 1 if brands else 0
        
        # Query parameter features
        query_params = parse_qs(parsed.query)
        features['query_param_count'] = len(query_params)
        
        # URL structure features
        features['url_depth'] = parsed.path.count('/')
        features['has_double_slash'] = 1 if '//' in parsed.path else 0
        features['has_at_sign'] = 1 if '@' in normalized_url else 0
        features['has_hex_encoding'] = 1 if re.search(r'%[0-9a-fA-F]{2}', normalized_url) else 0
        
        # Word-based features
        words = re.findall(r'[a-zA-Z]+', normalized_url)
        features['longest_word_length'] = max((len(w) for w in words), default=0)
        features['avg_word_length'] = sum(len(w) for w in words) / max(len(words), 1)
        
        # Suspicious keyword count
        url_lower = normalized_url.lower()
        features['suspicious_keyword_count'] = sum(1 for kw in self.SUSPICIOUS_KEYWORDS if kw in url_lower)
        
        # URL shortening service
        features['shortening_service'] = 1 if any(s in domain for s in self.SHORTENING_SERVICES) else 0
        
        return features
    
    def extract_feature_vector(self, url: str) -> np.ndarray:
        """
        Extract features as a numpy array for ML model input
        
        Args:
            url: URL to extract features from
            
        Returns:
            Numpy array of feature values
        """
        features = self.extract_features(url)
        return np.array([features[name] for name in self.FEATURE_NAMES])
    
    def extract_batch(self, urls: List[str]) -> Tuple[np.ndarray, List[Dict]]:
        """
        Extract features from multiple URLs
        
        Args:
            urls: List of URLs to process
            
        Returns:
            Tuple of (feature matrix, list of feature dictionaries)
        """
        feature_dicts = [self.extract_features(url) for url in urls]
        feature_matrix = np.array([[f[name] for name in self.FEATURE_NAMES] for f in feature_dicts])
        return feature_matrix, feature_dicts
    
    def _count_subdomains(self, domain: str) -> int:
        """Count number of subdomains"""
        parts = domain.split('.')
        return max(0, len(parts) - 2)
    
    def get_feature_importance_map(self) -> Dict[str, str]:
        """Get description of each feature's importance"""
        return {
            'url_length': 'Phishing URLs tend to be longer to hide suspicious elements',
            'domain_length': 'Legitimate domains are usually shorter and memorable',
            'path_length': 'Long paths may indicate redirect chains or obfuscation',
            'subdomain_count': 'Multiple subdomains can hide the real domain',
            'dot_count': 'Excessive dots may indicate subdomain abuse',
            'hyphen_count': 'Multiple hyphens are common in phishing domains',
            'at_count': '@ in URL can be used to mask the real destination',
            'has_ip': 'IP addresses instead of domains are highly suspicious',
            'has_https': 'HTTPS provides basic security (though phishing sites use it too)',
            'domain_entropy': 'Random-looking domains suggest auto-generation',
            'has_suspicious_tld': 'Certain TLDs are more commonly used for phishing',
            'has_brand_name': 'Brand names in non-official domains indicate impersonation',
            'suspicious_keyword_count': 'Phishing URLs contain action/urgency keywords',
            'shortening_service': 'Shortened URLs hide the true destination'
        }
    
    def normalize_features(self, features: np.ndarray, fit: bool = False) -> np.ndarray:
        """
        Normalize feature values for better ML performance
        
        Args:
            features: Feature matrix to normalize
            fit: Whether to fit the normalizer (True for training, False for inference)
            
        Returns:
            Normalized feature matrix
        """
        if not hasattr(self, '_feature_means') or fit:
            self._feature_means = np.mean(features, axis=0)
            self._feature_stds = np.std(features, axis=0)
            # Avoid division by zero
            self._feature_stds[self._feature_stds == 0] = 1
            
        return (features - self._feature_means) / self._feature_stds
    
    def get_feature_stats(self, features: Dict) -> Dict:
        """Get statistics about extracted features"""
        return {
            'total_features': len(features),
            'length_features': {
                'url_length': features['url_length'],
                'domain_length': features['domain_length'],
                'path_length': features['path_length']
            },
            'count_features': {
                'dots': features['dot_count'],
                'hyphens': features['hyphen_count'],
                'special_chars': features['special_char_count']
            },
            'boolean_features': {
                'has_ip': bool(features['has_ip']),
                'has_https': bool(features['has_https']),
                'has_suspicious_tld': bool(features['has_suspicious_tld']),
                'has_brand_name': bool(features['has_brand_name'])
            },
            'entropy': {
                'domain': round(features['domain_entropy'], 2),
                'path': round(features['path_entropy'], 2)
            }
        }
