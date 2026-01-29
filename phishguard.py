#!/usr/bin/env python3
"""
PhishGuard - Smart URL and Email Phishing Detection Engine
Main Application Entry Point

A comprehensive phishing detection tool that uses heuristic analysis
and machine learning to identify potentially malicious URLs and emails.

Author: PhishGuard Team
Version: 1.0.0
"""

import sys
import argparse
import json
from typing import Dict, List, Optional
from datetime import datetime

# Import PhishGuard modules
from modules import (
    URLAnalyzer,
    DomainChecker,
    FeatureExtractor,
    KeywordDetector,
    EmailParser,
    MLClassifier,
    PhishGuardUtils
)


class PhishGuard:
    """Main PhishGuard detection engine"""
    
    VERSION = "1.0.0"
    
    # Classification thresholds
    THRESHOLDS = {
        'phishing': 60,
        'suspicious': 30
    }
    
    def __init__(self, model_path: Optional[str] = None, verbose: bool = False):
        """
        Initialize PhishGuard engine
        
        Args:
            model_path: Optional path to pre-trained ML model
            verbose: Enable verbose output
        """
        self.verbose = verbose
        
        # Initialize all modules
        self.url_analyzer = URLAnalyzer()
        self.domain_checker = DomainChecker()
        self.feature_extractor = FeatureExtractor()
        self.keyword_detector = KeywordDetector()
        self.email_parser = EmailParser()
        self.ml_classifier = MLClassifier(model_path)
        
        if self.verbose:
            print(f"PhishGuard v{self.VERSION} initialized")
            
    def analyze_url(self, url: str, full_analysis: bool = True) -> Dict:
        """
        Perform comprehensive URL analysis
        
        Args:
            url: URL to analyze
            full_analysis: Whether to perform full analysis including domain checks
            
        Returns:
            Dictionary containing complete analysis results
        """
        results = {
            'input': url,
            'type': 'url',
            'timestamp': PhishGuardUtils.get_timestamp(),
            'version': self.VERSION
        }
        
        # Normalize URL
        normalized_url = PhishGuardUtils.normalize_url(url)
        results['normalized_url'] = normalized_url
        
        if self.verbose:
            print(f"\n{'='*60}")
            print(f"Analyzing URL: {url}")
            print(f"{'='*60}")
        
        # 1. URL Structure Analysis
        if self.verbose:
            print("\n[1/5] Analyzing URL structure...")
        results['url_analysis'] = self.url_analyzer.analyze(normalized_url)
        
        # 2. Keyword Detection
        if self.verbose:
            print("[2/5] Detecting suspicious keywords...")
        results['keyword_analysis'] = self.keyword_detector.detect(normalized_url, is_url=True)
        
        # 3. Feature Extraction
        if self.verbose:
            print("[3/5] Extracting features...")
        features = self.feature_extractor.extract_features(normalized_url)
        results['features'] = self.feature_extractor.get_feature_stats(features)
        
        # 4. Domain Checks (optional, requires network)
        if full_analysis:
            if self.verbose:
                print("[4/5] Checking domain information...")
            domain = PhishGuardUtils.extract_domain(normalized_url)
            results['domain_analysis'] = self.domain_checker.check(domain)
        else:
            results['domain_analysis'] = {'skipped': True}
            
        # 5. ML Classification
        if self.verbose:
            print("[5/5] Running ML classification...")
        results['ml_prediction'] = self.ml_classifier.predict(normalized_url)
        
        # Calculate final verdict
        results['verdict'] = self._calculate_verdict(results)
        
        if self.verbose:
            self._print_verdict(results['verdict'])
            
        return results
    
    def analyze_email(self, content: str, is_raw_email: bool = False) -> Dict:
        """
        Analyze email content for phishing indicators
        
        Args:
            content: Email content or body text
            is_raw_email: Whether content includes email headers
            
        Returns:
            Dictionary containing email analysis results
        """
        results = {
            'input_type': 'email',
            'timestamp': PhishGuardUtils.get_timestamp(),
            'version': self.VERSION
        }
        
        if self.verbose:
            print(f"\n{'='*60}")
            print("Analyzing Email Content")
            print(f"{'='*60}")
        
        # 1. Parse email
        if self.verbose:
            print("\n[1/3] Parsing email content...")
        results['email_analysis'] = self.email_parser.parse(content, is_raw_email)
        
        # 2. Analyze content for keywords
        if self.verbose:
            print("[2/3] Analyzing content for phishing indicators...")
        results['content_analysis'] = self.keyword_detector.analyze_email_content(content)
        
        # 3. Analyze extracted URLs
        if self.verbose:
            print("[3/3] Analyzing extracted URLs...")
        url_results = []
        for url_info in results['email_analysis'].get('urls', []):
            url_analysis = self.analyze_url(url_info['url'], full_analysis=False)
            url_results.append({
                'url': url_info['url'],
                'verdict': url_analysis['verdict']
            })
        results['url_verdicts'] = url_results
        
        # Calculate overall email verdict
        results['verdict'] = self._calculate_email_verdict(results)
        
        if self.verbose:
            self._print_verdict(results['verdict'])
            
        return results
    
    def quick_scan(self, url: str) -> Dict:
        """
        Perform quick URL scan without network checks
        
        Args:
            url: URL to scan
            
        Returns:
            Simplified verdict dictionary
        """
        normalized = PhishGuardUtils.normalize_url(url)
        
        # Quick heuristic analysis
        url_analysis = self.url_analyzer.analyze(normalized)
        keyword_analysis = self.keyword_detector.detect(normalized, is_url=True)
        ml_result = self.ml_classifier.predict(normalized)
        
        total_risk = (
            url_analysis['risk_score'] +
            keyword_analysis['risk_score'] +
            (ml_result['label'] * 25)
        ) / 3
        
        return {
            'url': url,
            'classification': self._risk_to_classification(total_risk),
            'risk_score': round(total_risk),
            'confidence': ml_result['confidence'],
            'top_concerns': (url_analysis['findings'] + keyword_analysis['findings'])[:5]
        }
    
    def batch_analyze(self, urls: List[str]) -> List[Dict]:
        """
        Analyze multiple URLs
        
        Args:
            urls: List of URLs to analyze
            
        Returns:
            List of verdict dictionaries
        """
        results = []
        total = len(urls)
        
        for i, url in enumerate(urls, 1):
            if self.verbose:
                print(f"\nProcessing {i}/{total}: {url[:50]}...")
            results.append(self.quick_scan(url))
            
        return results
    
    def _calculate_verdict(self, results: Dict) -> Dict:
        """Calculate final verdict from all analysis results"""
        # Collect all risk scores
        url_risk = results.get('url_analysis', {}).get('risk_score', 0)
        keyword_risk = results.get('keyword_analysis', {}).get('risk_score', 0)
        domain_risk = results.get('domain_analysis', {}).get('risk_score', 0)
        ml_label = results.get('ml_prediction', {}).get('label', 0)
        ml_confidence = results.get('ml_prediction', {}).get('confidence', 0.5)
        
        # Weighted average
        total_risk = (
            url_risk * 0.30 +
            keyword_risk * 0.20 +
            domain_risk * 0.25 +
            (ml_label * 33) * 0.25  # Convert label to ~0-66 scale
        )
        
        # Collect all findings
        all_findings = []
        all_findings.extend(results.get('url_analysis', {}).get('findings', []))
        all_findings.extend(results.get('keyword_analysis', {}).get('findings', []))
        all_findings.extend(results.get('domain_analysis', {}).get('findings', []))
        
        # Add ML reasons if available
        ml_reasons = results.get('ml_prediction', {}).get('reasons', [])
        all_findings.extend(ml_reasons)
        
        # Determine classification
        classification = self._risk_to_classification(total_risk)
        
        # Adjust confidence based on ML model
        confidence = (ml_confidence + (total_risk / 100)) / 2
        
        return {
            'classification': classification,
            'risk_score': round(total_risk),
            'confidence': round(min(confidence, 0.99), 2),
            'reasons': list(set(all_findings))[:10],  # Top 10 unique reasons
            'recommendation': self._get_recommendation(classification),
            'component_scores': {
                'url_structure': url_risk,
                'keywords': keyword_risk,
                'domain': domain_risk,
                'ml_model': ml_label * 33
            }
        }
    
    def _calculate_email_verdict(self, results: Dict) -> Dict:
        """Calculate verdict for email analysis"""
        email_risk = results.get('email_analysis', {}).get('risk_score', 0)
        content_risk = results.get('content_analysis', {}).get('risk_score', 0)
        
        # Check URL verdicts
        url_risks = []
        for url_result in results.get('url_verdicts', []):
            url_risks.append(url_result['verdict'].get('risk_score', 0))
            
        max_url_risk = max(url_risks) if url_risks else 0
        
        # Combined risk
        total_risk = (
            email_risk * 0.35 +
            content_risk * 0.35 +
            max_url_risk * 0.30
        )
        
        # Collect findings
        all_findings = []
        all_findings.extend(results.get('email_analysis', {}).get('findings', []))
        all_findings.extend(results.get('content_analysis', {}).get('findings', []))
        
        classification = self._risk_to_classification(total_risk)
        
        return {
            'classification': classification,
            'risk_score': round(total_risk),
            'confidence': round(min(total_risk / 100 + 0.5, 0.99), 2),
            'reasons': list(set(all_findings))[:10],
            'recommendation': self._get_recommendation(classification),
            'urls_found': len(results.get('url_verdicts', [])),
            'high_risk_urls': sum(1 for u in results.get('url_verdicts', []) 
                                 if u['verdict']['classification'] == 'Phishing')
        }
    
    def _risk_to_classification(self, risk_score: float) -> str:
        """Convert risk score to classification label"""
        if risk_score >= self.THRESHOLDS['phishing']:
            return 'Phishing'
        elif risk_score >= self.THRESHOLDS['suspicious']:
            return 'Suspicious'
        return 'Safe'
    
    def _get_recommendation(self, classification: str) -> str:
        """Get recommendation based on classification"""
        recommendations = {
            'Safe': 'This URL appears to be safe. However, always remain cautious when entering personal information.',
            'Suspicious': 'Exercise caution with this URL. Verify the source before clicking or entering any information.',
            'Phishing': 'WARNING: This URL shows strong indicators of phishing. Do NOT click, enter information, or download anything from this site.'
        }
        return recommendations.get(classification, 'Unable to determine safety. Proceed with caution.')
    
    def _print_verdict(self, verdict: Dict):
        """Print formatted verdict to console"""
        classification = verdict['classification']
        
        # Color codes
        colors = {
            'Safe': '\033[92m',      # Green
            'Suspicious': '\033[93m', # Yellow
            'Phishing': '\033[91m'    # Red
        }
        reset = '\033[0m'
        color = colors.get(classification, '')
        
        print(f"\n{'='*60}")
        print(f"  VERDICT: {color}{classification.upper()}{reset}")
        print(f"  Risk Score: {verdict['risk_score']}/100")
        print(f"  Confidence: {verdict['confidence']*100:.1f}%")
        print(f"{'='*60}")
        
        if verdict.get('reasons'):
            print("\n  Reasons:")
            for i, reason in enumerate(verdict['reasons'][:5], 1):
                print(f"    {i}. {reason}")
                
        print(f"\n  Recommendation: {verdict['recommendation']}")
        print()


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='PhishGuard - Smart URL and Email Phishing Detection Engine',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Analyze a URL:
    python phishguard.py -u "https://suspicious-site.com/login"
    
  Analyze an email file:
    python phishguard.py -e email.txt
    
  Quick scan multiple URLs:
    python phishguard.py -f urls.txt
    
  Interactive mode:
    python phishguard.py -i
        """
    )
    
    parser.add_argument('-u', '--url', help='URL to analyze')
    parser.add_argument('-e', '--email', help='Path to email file to analyze')
    parser.add_argument('-f', '--file', help='Path to file containing URLs (one per line)')
    parser.add_argument('-i', '--interactive', action='store_true', help='Interactive mode')
    parser.add_argument('-q', '--quick', action='store_true', help='Quick scan (no network checks)')
    parser.add_argument('-j', '--json', action='store_true', help='Output results as JSON')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-m', '--model', help='Path to ML model file')
    parser.add_argument('--version', action='version', version=f'PhishGuard {PhishGuard.VERSION}')
    
    args = parser.parse_args()
    
    # Initialize PhishGuard
    phishguard = PhishGuard(model_path=args.model, verbose=args.verbose)
    
    # Handle different modes
    if args.interactive:
        interactive_mode(phishguard, args.json)
    elif args.url:
        if args.quick:
            result = phishguard.quick_scan(args.url)
        else:
            result = phishguard.analyze_url(args.url)
        output_result(result, args.json)
    elif args.email:
        with open(args.email, 'r') as f:
            content = f.read()
        result = phishguard.analyze_email(content, is_raw_email=True)
        output_result(result, args.json)
    elif args.file:
        with open(args.file, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        results = phishguard.batch_analyze(urls)
        output_result(results, args.json)
    else:
        # No arguments - show help
        parser.print_help()
        print("\n" + "="*60)
        print("Quick start: python phishguard.py -i")
        print("="*60)


def interactive_mode(phishguard: PhishGuard, json_output: bool = False):
    """Run PhishGuard in interactive mode"""
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║          PhishGuard v{PhishGuard.VERSION} - Interactive Mode              ║
║       Smart URL and Email Phishing Detection Engine          ║
╚══════════════════════════════════════════════════════════════╝

Commands:
  url <URL>        - Analyze a URL
  email            - Analyze email content (multi-line, end with 'END')
  quick <URL>      - Quick scan a URL
  batch            - Analyze multiple URLs (one per line, end with 'END')
  help             - Show this help
  quit             - Exit

""")
    
    while True:
        try:
            user_input = input("PhishGuard> ").strip()
            
            if not user_input:
                continue
                
            parts = user_input.split(maxsplit=1)
            command = parts[0].lower()
            argument = parts[1] if len(parts) > 1 else None
            
            if command in ['quit', 'exit', 'q']:
                print("Goodbye! Stay safe online.")
                break
                
            elif command == 'help':
                print("""
Commands:
  url <URL>        - Perform full analysis on a URL
  quick <URL>      - Quick scan (no network checks)
  email            - Analyze email content
  batch            - Analyze multiple URLs
  help             - Show this help
  quit             - Exit the program
                """)
                
            elif command == 'url':
                if argument:
                    result = phishguard.analyze_url(argument)
                    output_result(result, json_output)
                else:
                    print("Usage: url <URL>")
                    
            elif command == 'quick':
                if argument:
                    result = phishguard.quick_scan(argument)
                    output_result(result, json_output)
                else:
                    print("Usage: quick <URL>")
                    
            elif command == 'email':
                print("Enter email content (type 'END' on a new line when done):")
                lines = []
                while True:
                    line = input()
                    if line.strip().upper() == 'END':
                        break
                    lines.append(line)
                content = '\n'.join(lines)
                result = phishguard.analyze_email(content)
                output_result(result, json_output)
                
            elif command == 'batch':
                print("Enter URLs (one per line, type 'END' when done):")
                urls = []
                while True:
                    line = input()
                    if line.strip().upper() == 'END':
                        break
                    if line.strip():
                        urls.append(line.strip())
                if urls:
                    results = phishguard.batch_analyze(urls)
                    output_result(results, json_output)
                else:
                    print("No URLs entered.")
                    
            else:
                # Try to analyze as URL directly
                if user_input.startswith(('http://', 'https://', 'www.')):
                    result = phishguard.quick_scan(user_input)
                    output_result(result, json_output)
                else:
                    print(f"Unknown command: {command}. Type 'help' for available commands.")
                    
        except KeyboardInterrupt:
            print("\nUse 'quit' to exit.")
        except Exception as e:
            print(f"Error: {e}")


def output_result(result: Dict, as_json: bool = False):
    """Output result in appropriate format"""
    if as_json:
        print(json.dumps(result, indent=2, default=str))
    else:
        if isinstance(result, list):
            # Batch results
            print(f"\n{'='*60}")
            print(f"  Batch Analysis Results ({len(result)} URLs)")
            print(f"{'='*60}\n")
            
            for i, r in enumerate(result, 1):
                classification = r['classification']
                colors = {'Safe': '\033[92m', 'Suspicious': '\033[93m', 'Phishing': '\033[91m'}
                reset = '\033[0m'
                color = colors.get(classification, '')
                
                print(f"  {i}. {r['url'][:50]}...")
                print(f"     {color}[{classification}]{reset} - Risk: {r['risk_score']}/100")
                if r.get('top_concerns'):
                    print(f"     Top concern: {r['top_concerns'][0]}")
                print()
                
            # Summary
            safe = sum(1 for r in result if r['classification'] == 'Safe')
            suspicious = sum(1 for r in result if r['classification'] == 'Suspicious')
            phishing = sum(1 for r in result if r['classification'] == 'Phishing')
            
            print(f"  Summary: {safe} Safe | {suspicious} Suspicious | {phishing} Phishing")
            print()
        else:
            # Single result
            if 'verdict' in result:
                # Full analysis result - print the verdict
                verdict = result['verdict']
                classification = verdict['classification']
                colors = {'Safe': '\033[92m', 'Suspicious': '\033[93m', 'Phishing': '\033[91m'}
                reset = '\033[0m'
                color = colors.get(classification, '')
                
                print(f"\n{'='*60}")
                print(f"  URL: {result.get('input', result.get('normalized_url', 'N/A'))}")
                print(f"  VERDICT: {color}{classification.upper()}{reset}")
                print(f"  Risk Score: {verdict['risk_score']}/100")
                print(f"  Confidence: {verdict['confidence']*100:.1f}%")
                print(f"{'='*60}")
                
                if verdict.get('reasons'):
                    print("\n  Reasons:")
                    for i, reason in enumerate(verdict['reasons'][:5], 1):
                        print(f"    {i}. {reason}")
                        
                print(f"\n  Recommendation: {verdict.get('recommendation', 'N/A')}")
                print()
            else:
                # Quick scan result
                classification = result['classification']
                colors = {'Safe': '\033[92m', 'Suspicious': '\033[93m', 'Phishing': '\033[91m'}
                reset = '\033[0m'
                color = colors.get(classification, '')
                
                print(f"\n{'='*60}")
                print(f"  URL: {result['url']}")
                print(f"  VERDICT: {color}{classification.upper()}{reset}")
                print(f"  Risk Score: {result['risk_score']}/100")
                print(f"{'='*60}")
                
                if result.get('top_concerns'):
                    print("\n  Top Concerns:")
                    for i, concern in enumerate(result['top_concerns'], 1):
                        print(f"    {i}. {concern}")
                print()


if __name__ == '__main__':
    main()
