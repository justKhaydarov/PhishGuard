"""
PhishGuard Keyword Detector Module
Detects suspicious keywords and patterns commonly found in phishing attempts
"""

import re
from typing import Dict, List, Tuple
from .utils import PhishGuardUtils


class KeywordDetector:
    """Detects suspicious keywords and phrases in URLs and text"""
    
    # Phishing-related keywords by category
    KEYWORD_CATEGORIES = {
        'urgency': [
            'urgent', 'immediately', 'expire', 'suspended', 'locked', 'limited',
            'alert', 'warning', 'attention', 'important', 'critical', 'final',
            'last chance', 'act now', 'deadline', 'hurry', '24 hours', '48 hours'
        ],
        'authentication': [
            'login', 'signin', 'sign-in', 'log-in', 'password', 'credential',
            'authenticate', 'verify', 'verification', 'confirm', 'validate',
            'security', 'secure', 'account', 'unlock', 'restore', 'recover',
            'reset', 'update', 'upgrade', 'reactivate'
        ],
        'financial': [
            'bank', 'credit', 'debit', 'card', 'payment', 'billing', 'invoice',
            'transaction', 'transfer', 'wire', 'refund', 'reward', 'prize',
            'winner', 'won', 'lottery', 'bitcoin', 'crypto', 'wallet', 'paypal',
            'venmo', 'cashapp', 'zelle'
        ],
        'personal_info': [
            'ssn', 'social security', 'tax', 'identity', 'personal', 'private',
            'confidential', 'sensitive', 'document', 'passport', 'license',
            'dob', 'date of birth', 'address', 'phone', 'email'
        ],
        'action_required': [
            'click here', 'click below', 'click now', 'download', 'open',
            'view', 'see', 'check', 'review', 'complete', 'submit', 'enter',
            'provide', 'fill', 'form', 'attachment', 'link'
        ],
        'threat': [
            'suspended', 'terminated', 'closed', 'blocked', 'restricted',
            'unauthorized', 'unusual', 'suspicious', 'fraud', 'illegal',
            'violation', 'compromised', 'hacked', 'breach'
        ],
        'impersonation': [
            'official', 'support', 'service', 'team', 'department', 'admin',
            'administrator', 'helpdesk', 'customer', 'client', 'member',
            'notification', 'notice', 'dear user', 'dear customer'
        ]
    }
    
    # Suspicious URL patterns
    URL_PATTERNS = {
        'data_uri': r'data:text/html',
        'javascript': r'javascript:',
        'double_slash': r'//.*//.*',
        'hex_encoding': r'%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}',
        'port_number': r':\d{4,5}(?:/|$)',
        'credential_in_url': r'://[^/]*:[^/]*@',
        'long_subdomain': r'^[a-z0-9-]{30,}\.',
        'many_hyphens': r'-{2,}|(-[a-z]+-){3,}'
    }
    
    def __init__(self):
        self.risk_score = 0
        self.findings = []
        
    def detect(self, text: str, is_url: bool = True) -> Dict:
        """
        Detect suspicious keywords and patterns
        
        Args:
            text: Text to analyze (URL or email content)
            is_url: Whether the text is a URL (affects pattern matching)
            
        Returns:
            Dictionary containing detection results
        """
        self.risk_score = 0
        self.findings = []
        
        results = {
            'text_analyzed': text[:100] + '...' if len(text) > 100 else text,
            'is_url': is_url
        }
        
        # Keyword detection
        results['keyword_matches'] = self._detect_keywords(text)
        
        # Pattern detection (more relevant for URLs)
        if is_url:
            results['pattern_matches'] = self._detect_url_patterns(text)
        else:
            results['pattern_matches'] = {}
            
        # Suspicious phrase detection
        results['phrase_matches'] = self._detect_suspicious_phrases(text)
        
        # Calculate category risk
        results['category_scores'] = self._calculate_category_scores(results['keyword_matches'])
        
        results['risk_score'] = min(self.risk_score, 100)
        results['findings'] = self.findings
        
        return results
    
    def _detect_keywords(self, text: str) -> Dict[str, List[str]]:
        """Detect suspicious keywords by category"""
        text_lower = text.lower()
        matches = {}
        
        for category, keywords in self.KEYWORD_CATEGORIES.items():
            category_matches = []
            for keyword in keywords:
                # Use word boundary matching for better accuracy
                pattern = r'\b' + re.escape(keyword) + r'\b'
                if re.search(pattern, text_lower):
                    category_matches.append(keyword)
                    
            if category_matches:
                matches[category] = category_matches
                
        return matches
    
    def _detect_url_patterns(self, url: str) -> Dict[str, bool]:
        """Detect suspicious URL patterns"""
        matches = {}
        
        for pattern_name, pattern in self.URL_PATTERNS.items():
            if re.search(pattern, url, re.IGNORECASE):
                matches[pattern_name] = True
                self.risk_score += self._get_pattern_risk(pattern_name)
                self.findings.append(f'Suspicious URL pattern: {pattern_name.replace("_", " ")}')
            else:
                matches[pattern_name] = False
                
        return matches
    
    def _get_pattern_risk(self, pattern_name: str) -> int:
        """Get risk score for specific pattern"""
        risk_scores = {
            'data_uri': 30,
            'javascript': 35,
            'double_slash': 15,
            'hex_encoding': 10,
            'port_number': 10,
            'credential_in_url': 40,
            'long_subdomain': 15,
            'many_hyphens': 10
        }
        return risk_scores.get(pattern_name, 5)
    
    def _detect_suspicious_phrases(self, text: str) -> List[Dict]:
        """Detect complete suspicious phrases"""
        text_lower = text.lower()
        phrases = []
        
        suspicious_phrases = [
            ('verify your account', 25, 'Common phishing phrase'),
            ('confirm your identity', 25, 'Identity theft indicator'),
            ('update your payment', 25, 'Financial phishing'),
            ('unusual activity', 20, 'Scare tactic'),
            ('account will be', 20, 'Threat indicator'),
            ('click here to', 15, 'Action request'),
            ('within 24 hours', 20, 'Urgency tactic'),
            ('dear valued customer', 15, 'Generic greeting'),
            ('your account has been', 20, 'Account threat'),
            ('we have detected', 15, 'False detection claim'),
            ('failed login attempt', 20, 'Security scare'),
            ('password expire', 20, 'Password phishing'),
            ('billing information', 15, 'Financial request'),
            ('credit card detail', 25, 'Card phishing'),
            ('social security number', 30, 'SSN phishing'),
            ('verify your email', 15, 'Email verification scam'),
            ('you have won', 25, 'Lottery scam'),
            ('claim your prize', 25, 'Prize scam'),
            ('log in to view', 15, 'Login trap'),
            ('suspended due to', 20, 'Suspension threat')
        ]
        
        for phrase, risk, description in suspicious_phrases:
            if phrase in text_lower:
                phrases.append({
                    'phrase': phrase,
                    'risk': risk,
                    'description': description
                })
                self.risk_score += risk
                self.findings.append(f'Suspicious phrase detected: "{phrase}" - {description}')
                
        return phrases
    
    def _calculate_category_scores(self, keyword_matches: Dict[str, List[str]]) -> Dict[str, int]:
        """Calculate risk scores by keyword category"""
        category_weights = {
            'urgency': 5,
            'authentication': 8,
            'financial': 10,
            'personal_info': 10,
            'action_required': 4,
            'threat': 7,
            'impersonation': 6
        }
        
        scores = {}
        for category, matches in keyword_matches.items():
            weight = category_weights.get(category, 5)
            score = len(matches) * weight
            scores[category] = min(score, 30)  # Cap per category
            
            if matches:
                self.risk_score += scores[category]
                self.findings.append(f'{category.title()} keywords detected: {", ".join(matches[:3])}{"..." if len(matches) > 3 else ""}')
                
        return scores
    
    def analyze_email_content(self, content: str) -> Dict:
        """Specialized analysis for email content"""
        results = self.detect(content, is_url=False)
        
        # Additional email-specific checks
        email_indicators = {
            'generic_greeting': bool(re.search(r'\b(dear\s+(user|customer|member|client|sir|madam))\b', content, re.I)),
            'urgency_count': len(re.findall(r'\b(urgent|immediate|asap|now|today)\b', content, re.I)),
            'exclamation_count': content.count('!'),
            'caps_ratio': sum(1 for c in content if c.isupper()) / max(len(content), 1),
            'url_count': len(re.findall(r'https?://[^\s<>"]+', content)),
            'has_html': bool(re.search(r'<[a-z][\s\S]*>', content, re.I))
        }
        
        results['email_indicators'] = email_indicators
        
        # Adjust risk for email-specific indicators
        if email_indicators['generic_greeting']:
            self.risk_score += 10
            self.findings.append('Generic greeting used instead of personal name')
            
        if email_indicators['urgency_count'] > 2:
            self.risk_score += 15
            self.findings.append(f'Multiple urgency indicators ({email_indicators["urgency_count"]})')
            
        if email_indicators['exclamation_count'] > 3:
            self.risk_score += 5
            self.findings.append('Excessive exclamation marks')
            
        if email_indicators['caps_ratio'] > 0.3:
            self.risk_score += 10
            self.findings.append('Excessive use of capital letters')
            
        results['risk_score'] = min(self.risk_score, 100)
        results['findings'] = self.findings
        
        return results
    
    def get_keyword_summary(self, matches: Dict[str, List[str]]) -> str:
        """Get human-readable summary of keyword matches"""
        if not matches:
            return "No suspicious keywords detected"
            
        summary_parts = []
        for category, keywords in matches.items():
            summary_parts.append(f"{category.replace('_', ' ').title()}: {', '.join(keywords[:3])}")
            
        return "; ".join(summary_parts)
