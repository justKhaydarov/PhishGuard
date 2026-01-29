# PhishGuard 🛡️

**Smart URL and Email Phishing Detection Engine**

PhishGuard is a comprehensive phishing detection tool that combines heuristic analysis with machine learning to identify potentially malicious URLs and emails.

## Features

- **URL Structure Analysis** - Analyzes URL components for suspicious patterns
- **Domain Age Check** - Verifies domain registration and age via WHOIS
- **HTTPS Verification** - Checks SSL certificate validity
- **Suspicious Keyword Detection** - Identifies phishing-related keywords
- **Machine Learning Classification** - Optional ML-based URL classification
- **Email Content Analysis** - Parses emails and extracts URLs for analysis
- **Batch Processing** - Analyze multiple URLs at once
- **Interactive Mode** - User-friendly command-line interface

## Installation

### 1. Clone or download the project

```bash
cd /path/to/PhishGuard
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

**Note:** Some features are optional:
- `scikit-learn` - Required for ML-based classification
- `python-whois` - Required for domain age checks

## Usage

### Command Line Interface

```bash
# Analyze a single URL
python phishguard.py -u "https://suspicious-site.com/login"

# Quick scan (no network checks)
python phishguard.py -q -u "https://example.com"

# Analyze an email file
python phishguard.py -e email.txt

# Batch analyze URLs from file
python phishguard.py -f urls.txt

# Interactive mode
python phishguard.py -i

# JSON output
python phishguard.py -u "https://example.com" -j

# Verbose output
python phishguard.py -u "https://example.com" -v
```

### Interactive Mode

```
PhishGuard> url https://paypa1-secure.verify-account.xyz/login
PhishGuard> quick https://google.com
PhishGuard> email
Enter email content (type 'END' on a new line when done):
Dear valued customer,
Your account has been suspended...
END
PhishGuard> batch
Enter URLs (one per line, type 'END' when done):
https://example1.com
https://example2.com
END
PhishGuard> quit
```

### Python API

```python
from phishguard import PhishGuard

# Initialize
pg = PhishGuard(verbose=True)

# Analyze URL
result = pg.analyze_url("https://suspicious-site.com/login")
print(result['verdict']['classification'])  # 'Safe', 'Suspicious', or 'Phishing'
print(result['verdict']['risk_score'])
print(result['verdict']['reasons'])

# Quick scan
result = pg.quick_scan("https://example.com")

# Analyze email
result = pg.analyze_email(email_content)

# Batch analyze
results = pg.batch_analyze(["url1", "url2", "url3"])
```

## Project Structure

```
PhishGuard/
├── phishguard.py           # Main application entry point
├── requirements.txt        # Python dependencies
├── README.md              # This file
└── modules/
    ├── __init__.py        # Module exports
    ├── url_analyzer.py    # URL structure analysis
    ├── domain_checker.py  # Domain/WHOIS verification
    ├── feature_extractor.py # ML feature extraction
    ├── keyword_detector.py # Suspicious keyword detection
    ├── email_parser.py    # Email content parsing
    ├── ml_classifier.py   # Machine learning classifier
    └── utils.py           # Utility functions
```

## Detection Methods

### Heuristic Analysis

PhishGuard analyzes URLs for:
- **Length anomalies** - Unusually long URLs/domains
- **IP addresses** - Use of IP instead of domain names
- **Suspicious TLDs** - Known risky top-level domains
- **Subdomain abuse** - Multiple subdomains to hide real domain
- **Special characters** - @ symbols, excessive hyphens
- **URL encoding** - Hex-encoded characters
- **Redirect patterns** - Embedded URLs
- **Homograph attacks** - Punycode/lookalike characters
- **Brand impersonation** - Known brand names in suspicious contexts

### Domain Verification

- DNS resolution check
- WHOIS registration date
- Domain age analysis
- SSL certificate validation
- Registrar information

### Machine Learning

When scikit-learn is installed:
- Random Forest classifier
- 34 extracted features per URL
- Heuristic fallback when untrained

## Classification

URLs are classified into three categories:

| Classification | Risk Score | Description |
|---------------|------------|-------------|
| **Safe** | 0-29 | Low risk, appears legitimate |
| **Suspicious** | 30-59 | Moderate risk, exercise caution |
| **Phishing** | 60-100 | High risk, likely malicious |

## Training Custom ML Models

```python
from modules import MLClassifier

# Initialize classifier
clf = MLClassifier()

# Generate training data template
clf.generate_training_data('training_data.json')

# Edit training_data.json with your labeled URLs

# Load and train
urls, labels = clf.load_training_data('training_data.json')
results = clf.train(urls, labels)

# Save model
clf.save_model('phishguard_model.pkl')

# Use trained model
pg = PhishGuard(model_path='phishguard_model.pkl')
```

## Example Output

```
============================================================
  VERDICT: PHISHING
  Risk Score: 78/100
  Confidence: 89.5%
============================================================

  Reasons:
    1. Uses suspicious top-level domain: .xyz
    2. Brand name(s) detected in subdomain: paypal
    3. Domain was registered only 5 days ago - highly suspicious
    4. Multiple subdomains detected (3) - often used to obscure real domain
    5. Authentication-related keywords detected: login, verify

  Recommendation: WARNING: This URL shows strong indicators of phishing. 
  Do NOT click, enter information, or download anything from this site.
```

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## Disclaimer

PhishGuard is a tool to assist in identifying potential phishing attempts. It should not be used as the sole method of protection. Always:
- Keep your software updated
- Use reputable antivirus software
- Enable two-factor authentication
- Report phishing attempts to relevant authorities

## License

MIT License - See LICENSE file for details
