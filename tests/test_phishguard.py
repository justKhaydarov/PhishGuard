#!/usr/bin/env python3
"""
PhishGuard Test Suite
Tests for all modules
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import (
    URLAnalyzer,
    DomainChecker,
    FeatureExtractor,
    KeywordDetector,
    EmailParser,
    MLClassifier,
    PhishGuardUtils
)


def test_utils():
    """Test utility functions"""
    print("\n[TEST] PhishGuardUtils")
    print("-" * 40)
    
    # Test domain extraction
    assert PhishGuardUtils.extract_domain("https://www.google.com/search") == "google.com"
    assert PhishGuardUtils.extract_domain("http://192.168.1.1/login") == "192.168.1.1"
    print("✓ Domain extraction")
    
    # Test IP detection
    assert PhishGuardUtils.is_ip_address("192.168.1.1") == True
    assert PhishGuardUtils.is_ip_address("google.com") == False
    print("✓ IP address detection")
    
    # Test entropy calculation
    entropy = PhishGuardUtils.calculate_entropy("aaaaaa")
    assert entropy == 0.0
    entropy = PhishGuardUtils.calculate_entropy("abcdef")
    assert entropy > 2.0
    print("✓ Entropy calculation")
    
    # Test suspicious TLD check
    is_suspicious, tld = PhishGuardUtils.check_suspicious_tld("phishing-site.xyz")
    assert is_suspicious == True
    assert tld == ".xyz"
    print("✓ Suspicious TLD detection")
    
    # Test brand detection
    brands = PhishGuardUtils.find_brand_impersonation("paypal-secure-login.com")
    assert "paypal" in brands
    print("✓ Brand impersonation detection")
    
    print("All utility tests passed! ✓")


def test_url_analyzer():
    """Test URL analyzer"""
    print("\n[TEST] URLAnalyzer")
    print("-" * 40)
    
    analyzer = URLAnalyzer()
    
    # Test safe URL
    result = analyzer.analyze("https://www.google.com")
    assert result['risk_score'] < 30
    print(f"✓ Safe URL (google.com): risk={result['risk_score']}")
    
    # Test suspicious URL
    result = analyzer.analyze("http://login-secure.suspicious-site.xyz/verify")
    assert result['risk_score'] >= 30
    print(f"✓ Suspicious URL: risk={result['risk_score']}")
    
    # Test phishing indicators
    result = analyzer.analyze("http://192.168.1.1/paypal/login.php")
    assert result['ip_check']['is_ip_address'] == True
    print(f"✓ IP address URL: risk={result['risk_score']}")
    
    # Test @ symbol detection
    result = analyzer.analyze("http://google.com@evil.com/login")
    assert result['special_chars']['char_counts']['at_signs'] > 0
    print(f"✓ @ symbol detection: risk={result['risk_score']}")
    
    print("All URL analyzer tests passed! ✓")


def test_keyword_detector():
    """Test keyword detector"""
    print("\n[TEST] KeywordDetector")
    print("-" * 40)
    
    detector = KeywordDetector()
    
    # Test phishing keywords in URL
    result = detector.detect("http://verify-your-account-login-secure.com")
    assert 'authentication' in result['keyword_matches']
    print(f"✓ Authentication keywords detected: {result['keyword_matches'].get('authentication', [])}")
    
    # Test email content analysis
    email_content = """
    Dear valued customer,
    
    Your account has been suspended due to suspicious activity.
    Click here immediately to verify your identity within 24 hours
    or your account will be terminated.
    
    Enter your password and credit card details to confirm.
    """
    
    result = detector.analyze_email_content(email_content)
    assert result['risk_score'] > 20
    print(f"✓ Email phishing indicators: risk={result['risk_score']}, generic_greeting={result['email_indicators'].get('generic_greeting', False)}")
    
    print("All keyword detector tests passed! ✓")


def test_feature_extractor():
    """Test feature extractor"""
    print("\n[TEST] FeatureExtractor")
    print("-" * 40)
    
    extractor = FeatureExtractor()
    
    # Test feature extraction
    features = extractor.extract_features("https://www.google.com/search?q=test")
    assert 'url_length' in features
    assert 'domain_entropy' in features
    assert features['has_https'] == 1
    print(f"✓ Feature extraction: {len(features)} features")
    
    # Test feature vector
    vector = extractor.extract_feature_vector("http://suspicious-site.xyz")
    assert len(vector) == len(FeatureExtractor.FEATURE_NAMES)
    print(f"✓ Feature vector: {len(vector)} dimensions")
    
    # Test batch extraction
    urls = ["https://google.com", "http://phishing.xyz"]
    matrix, dicts = extractor.extract_batch(urls)
    assert matrix.shape[0] == 2
    print(f"✓ Batch extraction: {matrix.shape}")
    
    print("All feature extractor tests passed! ✓")


def test_email_parser():
    """Test email parser"""
    print("\n[TEST] EmailParser")
    print("-" * 40)
    
    parser = EmailParser()
    
    # Test URL extraction
    email = """
    Please visit https://legitimate-site.com/page
    Or click here: http://phishing-site.xyz/login
    Check out www.example.com for more info.
    """
    
    result = parser.parse(email)
    assert len(result['urls']) >= 3
    print(f"✓ URL extraction: found {len(result['urls'])} URLs")
    
    # Test phishing pattern detection
    phishing_email = """
    Dear valued customer,
    
    We have detected unauthorized access to your account.
    Your account will be suspended within 24 hours.
    
    Click here to verify: http://fake-bank.com/verify
    """
    
    result = parser.parse(phishing_email)
    assert 'urgency' in result['pattern_matches'] or 'threat' in result['pattern_matches']
    print(f"✓ Phishing patterns: {list(result['pattern_matches'].keys())}")
    
    print("All email parser tests passed! ✓")


def test_ml_classifier():
    """Test ML classifier"""
    print("\n[TEST] MLClassifier")
    print("-" * 40)
    
    classifier = MLClassifier()
    
    # Test heuristic classification (no trained model)
    result = classifier.predict("https://www.google.com")
    assert result['classification'] in ['Safe', 'Suspicious', 'Phishing']
    print(f"✓ Heuristic prediction (google.com): {result['classification']}")
    
    result = classifier.predict("http://paypa1-verify.xyz/login")
    print(f"✓ Heuristic prediction (suspicious): {result['classification']}, risk={result.get('risk_score', 'N/A')}")
    
    # Test model stats
    stats = classifier.get_model_stats()
    assert 'sklearn_available' in stats
    print(f"✓ Model stats: sklearn={stats['sklearn_available']}, trained={stats['is_trained']}")
    
    print("All ML classifier tests passed! ✓")


def test_integration():
    """Test full integration"""
    print("\n[TEST] Integration Test")
    print("-" * 40)
    
    from phishguard import PhishGuard
    
    pg = PhishGuard(verbose=False)
    
    # Test safe URL
    result = pg.analyze_url("https://www.github.com", full_analysis=False)
    assert 'verdict' in result
    assert result['verdict']['classification'] in ['Safe', 'Suspicious', 'Phishing']
    print(f"✓ Full URL analysis (github.com): {result['verdict']['classification']}")
    
    # Test suspicious URL
    result = pg.quick_scan("http://paypal-verify-secure.xyz/account/login")
    assert result['classification'] in ['Suspicious', 'Phishing']
    print(f"✓ Quick scan (phishing URL): {result['classification']}")
    
    # Test batch analysis
    urls = [
        "https://google.com",
        "http://suspicious-login.tk",
        "http://192.168.1.1/malware.exe"
    ]
    results = pg.batch_analyze(urls)
    assert len(results) == 3
    print(f"✓ Batch analysis: {len(results)} URLs processed")
    
    print("All integration tests passed! ✓")


def run_all_tests():
    """Run all tests"""
    print("=" * 60)
    print("PhishGuard Test Suite")
    print("=" * 60)
    
    try:
        test_utils()
        test_url_analyzer()
        test_keyword_detector()
        test_feature_extractor()
        test_email_parser()
        test_ml_classifier()
        test_integration()
        
        print("\n" + "=" * 60)
        print("ALL TESTS PASSED! ✓")
        print("=" * 60)
        
    except AssertionError as e:
        print(f"\n✗ Test failed: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    run_all_tests()
