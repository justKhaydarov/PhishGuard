"""
PhishGuard Email Parser Module
Parses email content to extract URLs and analyze for phishing
"""

import re
from typing import Dict, List, Optional, Tuple
from email import message_from_string
from email.header import decode_header
from html.parser import HTMLParser
from .utils import PhishGuardUtils


class LinkExtractor(HTMLParser):
    """HTML Parser to extract links from HTML content"""
    
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_link = None
        self.link_text = ''
        
    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            for attr, value in attrs:
                if attr == 'href' and value:
                    self.current_link = value
                    self.link_text = ''
                    
    def handle_endtag(self, tag):
        if tag == 'a' and self.current_link:
            self.links.append({
                'url': self.current_link,
                'text': self.link_text.strip()
            })
            self.current_link = None
            self.link_text = ''
            
    def handle_data(self, data):
        if self.current_link is not None:
            self.link_text += data
            

class EmailParser:
    """Parses email content and extracts URLs for phishing analysis"""
    
    # Common phishing email patterns
    PHISHING_PATTERNS = {
        'urgency': [
            r'urgent\s+action\s+required',
            r'immediate\s+attention',
            r'account\s+will\s+be\s+(suspended|terminated|closed)',
            r'within\s+\d+\s+(hours?|days?)',
            r'expires?\s+today',
            r'last\s+(warning|notice|chance)'
        ],
        'impersonation': [
            r'dear\s+(valued\s+)?customer',
            r'dear\s+user',
            r'dear\s+account\s+holder',
            r'dear\s+sir/?madam',
            r'(security|support|service)\s+team',
            r'(official|automated)\s+(notice|notification|message)'
        ],
        'action_request': [
            r'click\s+(here|below|the\s+link)',
            r'verify\s+your\s+(account|identity|information)',
            r'confirm\s+your\s+(identity|details|information)',
            r'update\s+your\s+(payment|billing|account)',
            r'download\s+the\s+attachment',
            r'fill\s+(out|in)\s+the\s+form'
        ],
        'threat': [
            r'unauthorized\s+(access|activity|login)',
            r'suspicious\s+activity',
            r'unusual\s+(sign-?in|activity|login)',
            r'your\s+account\s+(has\s+been|was)\s+(compromised|hacked)',
            r'security\s+breach',
            r'failed\s+(login|verification)\s+attempt'
        ]
    }
    
    def __init__(self):
        self.risk_score = 0
        self.findings = []
        
    def parse(self, content: str, is_raw_email: bool = False) -> Dict:
        """
        Parse email content and extract relevant information
        
        Args:
            content: Email content (raw email or just body text)
            is_raw_email: Whether content is a full raw email with headers
            
        Returns:
            Dictionary containing parsed email information
        """
        self.risk_score = 0
        self.findings = []
        
        results = {
            'is_raw_email': is_raw_email
        }
        
        if is_raw_email:
            # Parse as full email
            results['headers'] = self._parse_headers(content)
            results['body'] = self._extract_body(content)
        else:
            results['headers'] = {}
            results['body'] = content
            
        # Extract URLs from body
        results['urls'] = self._extract_urls(results['body'])
        
        # Check for HTML content
        results['has_html'] = bool(re.search(r'<[a-z][\s\S]*>', results['body'], re.I))
        
        if results['has_html']:
            results['html_links'] = self._extract_html_links(results['body'])
        else:
            results['html_links'] = []
            
        # Analyze email patterns
        results['pattern_matches'] = self._analyze_patterns(results['body'])
        
        # Check for mismatched links
        if results['html_links']:
            results['mismatched_links'] = self._check_mismatched_links(results['html_links'])
        else:
            results['mismatched_links'] = []
            
        # Analyze sender (if available)
        if results['headers'].get('from'):
            results['sender_analysis'] = self._analyze_sender(results['headers']['from'])
        else:
            results['sender_analysis'] = {}
            
        # Check for attachments mention
        results['mentions_attachment'] = self._check_attachment_mention(results['body'])
        
        results['risk_score'] = min(self.risk_score, 100)
        results['findings'] = self.findings
        
        return results
    
    def _parse_headers(self, raw_email: str) -> Dict:
        """Parse email headers"""
        headers = {}
        
        try:
            msg = message_from_string(raw_email)
            
            # Extract key headers
            header_fields = ['from', 'to', 'subject', 'date', 'reply-to', 
                           'return-path', 'received', 'x-mailer']
            
            for field in header_fields:
                value = msg.get(field)
                if value:
                    # Decode if needed
                    decoded_parts = decode_header(value)
                    decoded_value = ''
                    for part, encoding in decoded_parts:
                        if isinstance(part, bytes):
                            decoded_value += part.decode(encoding or 'utf-8', errors='replace')
                        else:
                            decoded_value += part
                    headers[field] = decoded_value
                    
            # Check for suspicious headers
            self._analyze_headers(headers)
            
        except Exception as e:
            headers['parse_error'] = str(e)
            
        return headers
    
    def _analyze_headers(self, headers: Dict):
        """Analyze headers for suspicious patterns"""
        # Check Reply-To vs From mismatch
        if headers.get('reply-to') and headers.get('from'):
            from_domain = self._extract_email_domain(headers['from'])
            reply_domain = self._extract_email_domain(headers['reply-to'])
            
            if from_domain and reply_domain and from_domain != reply_domain:
                self.risk_score += 20
                self.findings.append(f'Reply-To domain ({reply_domain}) differs from From domain ({from_domain})')
                
        # Check for suspicious X-Mailer
        if headers.get('x-mailer'):
            mailer = headers['x-mailer'].lower()
            suspicious_mailers = ['php', 'mass mailer', 'bulk']
            if any(s in mailer for s in suspicious_mailers):
                self.risk_score += 15
                self.findings.append(f'Suspicious email client/mailer: {headers["x-mailer"]}')
                
    def _extract_email_domain(self, email_str: str) -> Optional[str]:
        """Extract domain from email address"""
        match = re.search(r'@([a-zA-Z0-9.-]+)', email_str)
        return match.group(1).lower() if match else None
    
    def _extract_body(self, raw_email: str) -> str:
        """Extract body from raw email"""
        try:
            msg = message_from_string(raw_email)
            
            body = ''
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    if content_type in ['text/plain', 'text/html']:
                        payload = part.get_payload(decode=True)
                        if payload:
                            charset = part.get_content_charset() or 'utf-8'
                            body += payload.decode(charset, errors='replace')
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    body = payload.decode(charset, errors='replace')
                else:
                    body = msg.get_payload()
                    
            return body
            
        except Exception:
            # Fallback: try to find body after headers
            parts = raw_email.split('\n\n', 1)
            return parts[1] if len(parts) > 1 else raw_email
    
    def _extract_urls(self, text: str) -> List[Dict]:
        """Extract all URLs from text"""
        # URL pattern
        url_pattern = r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+'
        
        urls = []
        seen = set()
        
        for match in re.finditer(url_pattern, text, re.IGNORECASE):
            url = match.group()
            # Clean up trailing punctuation
            url = re.sub(r'[.,;:!?]+$', '', url)
            
            if url not in seen:
                seen.add(url)
                normalized = PhishGuardUtils.normalize_url(url)
                domain = PhishGuardUtils.extract_domain(normalized)
                
                urls.append({
                    'url': url,
                    'normalized': normalized,
                    'domain': domain,
                    'position': match.start()
                })
                
        return urls
    
    def _extract_html_links(self, html_content: str) -> List[Dict]:
        """Extract links from HTML content"""
        parser = LinkExtractor()
        try:
            parser.feed(html_content)
        except:
            pass
        return parser.links
    
    def _check_mismatched_links(self, html_links: List[Dict]) -> List[Dict]:
        """Check for links where display text doesn't match URL"""
        mismatched = []
        
        for link in html_links:
            url = link['url']
            text = link['text']
            
            # Check if display text looks like a URL
            if re.match(r'https?://|www\.', text, re.I):
                text_domain = PhishGuardUtils.extract_domain(text)
                url_domain = PhishGuardUtils.extract_domain(url)
                
                if text_domain and url_domain and text_domain != url_domain:
                    mismatched.append({
                        'display_text': text,
                        'actual_url': url,
                        'display_domain': text_domain,
                        'actual_domain': url_domain
                    })
                    self.risk_score += 30
                    self.findings.append(f'Mismatched link: displays "{text_domain}" but goes to "{url_domain}"')
                    
        return mismatched
    
    def _analyze_patterns(self, text: str) -> Dict[str, List[str]]:
        """Analyze email for phishing patterns"""
        matches = {}
        text_lower = text.lower()
        
        for category, patterns in self.PHISHING_PATTERNS.items():
            category_matches = []
            for pattern in patterns:
                found = re.findall(pattern, text_lower)
                if found:
                    category_matches.extend(found if isinstance(found[0], str) else [f[0] for f in found])
                    
            if category_matches:
                matches[category] = list(set(category_matches))[:5]  # Limit to 5 per category
                
                # Add to risk score based on category
                risk_addition = {
                    'urgency': 15,
                    'impersonation': 10,
                    'action_request': 15,
                    'threat': 20
                }.get(category, 10)
                
                self.risk_score += risk_addition
                self.findings.append(f'{category.title()} pattern detected: {", ".join(matches[category][:2])}')
                
        return matches
    
    def _analyze_sender(self, from_header: str) -> Dict:
        """Analyze sender information"""
        result = {
            'email': None,
            'display_name': None,
            'domain': None,
            'suspicious': False,
            'reasons': []
        }
        
        # Extract email and display name
        email_match = re.search(r'<([^>]+)>', from_header)
        if email_match:
            result['email'] = email_match.group(1)
            result['display_name'] = from_header[:email_match.start()].strip(' "\'')
        else:
            result['email'] = from_header.strip()
            
        if result['email']:
            result['domain'] = self._extract_email_domain(result['email'])
            
        # Check for brand impersonation in display name
        if result['display_name']:
            brands = PhishGuardUtils.find_brand_impersonation(result['display_name'])
            if brands and result['domain']:
                # Check if domain matches brand
                for brand in brands:
                    if brand not in result['domain'].lower():
                        result['suspicious'] = True
                        result['reasons'].append(f'Display name mentions {brand} but domain is {result["domain"]}')
                        self.risk_score += 20
                        self.findings.append(f'Sender impersonation: claims to be {brand} but email is from {result["domain"]}')
                        
        # Check for suspicious sender patterns
        if result['email']:
            # Random-looking email
            local_part = result['email'].split('@')[0]
            if len(local_part) > 20 and re.search(r'\d{5,}', local_part):
                result['suspicious'] = True
                result['reasons'].append('Email address appears randomly generated')
                self.risk_score += 10
                
        return result
    
    def _check_attachment_mention(self, text: str) -> Dict:
        """Check for attachment-related content"""
        result = {
            'mentions_attachment': False,
            'attachment_types': [],
            'suspicious': False
        }
        
        # Check for attachment mentions
        if re.search(r'\b(attachment|attached|enclosed|see\s+attached)\b', text, re.I):
            result['mentions_attachment'] = True
            
            # Check for dangerous file type mentions
            dangerous_types = ['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.jar', 
                            '.msi', '.ps1', '.zip', '.rar', '.7z']
            
            for ext in dangerous_types:
                if ext in text.lower():
                    result['attachment_types'].append(ext)
                    
            if result['attachment_types']:
                result['suspicious'] = True
                self.risk_score += 15
                self.findings.append(f'Email mentions potentially dangerous file types: {", ".join(result["attachment_types"])}')
                
        return result
    
    def get_url_count(self, results: Dict) -> int:
        """Get total number of unique URLs found"""
        return len(results.get('urls', []))
    
    def get_high_risk_urls(self, results: Dict, threshold: int = 50) -> List[str]:
        """Get URLs that exceed risk threshold"""
        # This would integrate with URLAnalyzer for actual risk scoring
        return [u['url'] for u in results.get('urls', [])]
