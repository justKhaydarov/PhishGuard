"""
PhishGuard ML Classifier Module
Machine learning-based phishing URL classification
"""

import os
import pickle
import json
from typing import Dict, List, Tuple, Optional, Union
import numpy as np

# Try to import sklearn
try:
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from .feature_extractor import FeatureExtractor


class MLClassifier:
    """Machine learning classifier for phishing URL detection"""
    
    # Classification labels
    LABELS = {
        0: 'Safe',
        1: 'Suspicious',
        2: 'Phishing'
    }
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize the ML classifier
        
        Args:
            model_path: Path to load pre-trained model from
        """
        self.sklearn_available = SKLEARN_AVAILABLE
        self.feature_extractor = FeatureExtractor()
        self.model = None
        self.scaler = None
        self.is_trained = False
        self.model_info = {}
        
        if model_path and os.path.exists(model_path):
            self.load_model(model_path)
        elif SKLEARN_AVAILABLE:
            self._initialize_model()
            
    def _initialize_model(self):
        """Initialize the ML model"""
        if not SKLEARN_AVAILABLE:
            return
            
        # Use Random Forest as default classifier
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        )
        self.scaler = StandardScaler()
        
    def train(self, urls: List[str], labels: List[int], 
              test_size: float = 0.2) -> Dict:
        """
        Train the classifier on labeled URL data
        
        Args:
            urls: List of URLs
            labels: List of labels (0=Safe, 1=Suspicious, 2=Phishing)
            test_size: Proportion of data to use for testing
            
        Returns:
            Dictionary containing training results
        """
        if not SKLEARN_AVAILABLE:
            return {'error': 'scikit-learn is not installed'}
            
        # Extract features
        print("Extracting features from URLs...")
        X, _ = self.feature_extractor.extract_batch(urls)
        y = np.array(labels)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Train model
        print("Training model...")
        self.model.fit(X_train_scaled, y_train)
        self.is_trained = True
        
        # Evaluate
        y_pred = self.model.predict(X_test_scaled)
        
        # Cross-validation
        cv_scores = cross_val_score(self.model, X_train_scaled, y_train, cv=5)
        
        results = {
            'accuracy': accuracy_score(y_test, y_pred),
            'cv_mean': cv_scores.mean(),
            'cv_std': cv_scores.std(),
            'classification_report': classification_report(y_test, y_pred, 
                                                          target_names=['Safe', 'Suspicious', 'Phishing'],
                                                          output_dict=True),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist(),
            'feature_importance': self._get_feature_importance(),
            'train_samples': len(X_train),
            'test_samples': len(X_test)
        }
        
        self.model_info = {
            'accuracy': results['accuracy'],
            'cv_score': results['cv_mean'],
            'trained_samples': len(urls)
        }
        
        print(f"Training complete. Accuracy: {results['accuracy']:.4f}")
        return results
    
    def predict(self, url: str) -> Dict:
        """
        Predict phishing likelihood for a single URL
        
        Args:
            url: URL to classify
            
        Returns:
            Dictionary containing prediction results
        """
        if not self.is_trained:
            return self._heuristic_classify(url)
            
        # Extract features
        features = self.feature_extractor.extract_features(url)
        X = np.array([[features[name] for name in FeatureExtractor.FEATURE_NAMES]])
        
        # Scale features
        X_scaled = self.scaler.transform(X)
        
        # Predict
        prediction = self.model.predict(X_scaled)[0]
        probabilities = self.model.predict_proba(X_scaled)[0]
        
        # Get top contributing features
        contributing_features = self._get_contributing_features(features)
        
        return {
            'url': url,
            'classification': self.LABELS[prediction],
            'label': int(prediction),
            'confidence': float(max(probabilities)),
            'probabilities': {
                'safe': float(probabilities[0]) if len(probabilities) > 0 else 0,
                'suspicious': float(probabilities[1]) if len(probabilities) > 1 else 0,
                'phishing': float(probabilities[2]) if len(probabilities) > 2 else 0
            },
            'contributing_features': contributing_features,
            'method': 'ml_model'
        }
    
    def predict_batch(self, urls: List[str]) -> List[Dict]:
        """
        Predict phishing likelihood for multiple URLs
        
        Args:
            urls: List of URLs to classify
            
        Returns:
            List of prediction dictionaries
        """
        return [self.predict(url) for url in urls]
    
    def _heuristic_classify(self, url: str) -> Dict:
        """
        Fallback heuristic classification when model is not trained
        
        Args:
            url: URL to classify
            
        Returns:
            Dictionary containing classification results
        """
        features = self.feature_extractor.extract_features(url)
        
        risk_score = 0
        reasons = []
        
        # Apply heuristic rules
        if features['has_ip']:
            risk_score += 30
            reasons.append('Uses IP address instead of domain')
            
        if not features['has_https']:
            risk_score += 10
            reasons.append('No HTTPS encryption')
            
        if features['url_length'] > 75:
            risk_score += 15
            reasons.append(f'Long URL ({features["url_length"]} chars)')
            
        if features['subdomain_count'] >= 3:
            risk_score += 15
            reasons.append(f'Multiple subdomains ({features["subdomain_count"]})')
            
        if features['at_count'] > 0:
            risk_score += 25
            reasons.append('Contains @ symbol')
            
        if features['has_suspicious_tld']:
            risk_score += 12
            reasons.append('Suspicious TLD')
            
        if features['domain_entropy'] > 4.0:
            risk_score += 15
            reasons.append('High domain randomness')
            
        if features['suspicious_keyword_count'] > 2:
            risk_score += 10 * features['suspicious_keyword_count']
            reasons.append(f'Suspicious keywords detected')
            
        if features['shortening_service']:
            risk_score += 10
            reasons.append('URL shortening service')
            
        if features['has_brand_name']:
            risk_score += 15
            reasons.append('Contains brand name')
            
        # Determine classification
        if risk_score >= 50:
            classification = 'Phishing'
            label = 2
        elif risk_score >= 25:
            classification = 'Suspicious'
            label = 1
        else:
            classification = 'Safe'
            label = 0
            
        confidence = min(0.95, 0.5 + (risk_score / 100) * 0.45)
        
        return {
            'url': url,
            'classification': classification,
            'label': label,
            'confidence': round(confidence, 2),
            'risk_score': risk_score,
            'reasons': reasons,
            'method': 'heuristic'
        }
    
    def _get_feature_importance(self) -> Dict[str, float]:
        """Get feature importance from trained model"""
        if not self.is_trained or not hasattr(self.model, 'feature_importances_'):
            return {}
            
        importance = self.model.feature_importances_
        feature_names = FeatureExtractor.FEATURE_NAMES
        
        # Sort by importance
        indices = np.argsort(importance)[::-1]
        
        return {
            feature_names[i]: round(float(importance[i]), 4)
            for i in indices[:10]  # Top 10 features
        }
    
    def _get_contributing_features(self, features: Dict) -> List[Dict]:
        """Get features contributing to the prediction"""
        contributors = []
        
        # Check each feature against thresholds
        thresholds = {
            'url_length': (75, 'Long URL'),
            'domain_length': (30, 'Long domain'),
            'subdomain_count': (2, 'Multiple subdomains'),
            'at_count': (0, 'Contains @ symbol'),
            'domain_entropy': (4.0, 'Random-looking domain'),
            'suspicious_keyword_count': (1, 'Suspicious keywords'),
            'has_ip': (0.5, 'Uses IP address'),
            'has_suspicious_tld': (0.5, 'Suspicious TLD'),
            'shortening_service': (0.5, 'URL shortening')
        }
        
        for feature, (threshold, description) in thresholds.items():
            value = features.get(feature, 0)
            if value > threshold:
                contributors.append({
                    'feature': feature,
                    'value': value,
                    'description': description
                })
                
        return contributors
    
    def save_model(self, path: str):
        """Save trained model to file"""
        if not self.is_trained:
            raise ValueError("Model must be trained before saving")
            
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'model_info': self.model_info
        }
        
        with open(path, 'wb') as f:
            pickle.dump(model_data, f)
            
        print(f"Model saved to {path}")
    
    def load_model(self, path: str):
        """Load trained model from file"""
        if not SKLEARN_AVAILABLE:
            raise ImportError("scikit-learn is required to load models")
            
        with open(path, 'rb') as f:
            model_data = pickle.load(f)
            
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.model_info = model_data.get('model_info', {})
        self.is_trained = True
        
        print(f"Model loaded from {path}")
    
    def generate_training_data(self, output_path: str):
        """Generate sample training data template"""
        template = {
            'description': 'PhishGuard training data template',
            'labels': {
                '0': 'Safe',
                '1': 'Suspicious',
                '2': 'Phishing'
            },
            'data': [
                {'url': 'https://www.google.com', 'label': 0},
                {'url': 'https://www.amazon.com/products', 'label': 0},
                {'url': 'http://login-verify-account.suspicious-site.xyz', 'label': 1},
                {'url': 'http://192.168.1.1/paypal/login.php', 'label': 2},
                {'url': 'http://paypa1-secure.com/verify', 'label': 2}
            ],
            'instructions': 'Add more URLs with their labels to train the model'
        }
        
        with open(output_path, 'w') as f:
            json.dump(template, f, indent=2)
            
        print(f"Training data template saved to {output_path}")
        return output_path
    
    def load_training_data(self, path: str) -> Tuple[List[str], List[int]]:
        """Load training data from JSON file"""
        with open(path, 'r') as f:
            data = json.load(f)
            
        urls = [item['url'] for item in data['data']]
        labels = [item['label'] for item in data['data']]
        
        return urls, labels
    
    def get_model_stats(self) -> Dict:
        """Get model statistics and info"""
        model_type = None
        if self.model is not None:
            model_type = type(self.model).__name__
            
        return {
            'sklearn_available': self.sklearn_available,
            'is_trained': self.is_trained,
            'model_type': model_type,
            'model_info': self.model_info,
            'feature_count': len(FeatureExtractor.FEATURE_NAMES)
        }
