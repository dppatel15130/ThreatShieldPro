"""
Threat Shield Pro - ML Anomaly Detection
Lightweight behavioral anomaly detection using Isolation Forest
"""

import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from typing import Dict, List, Optional, Tuple
from pathlib import Path
from src.logger import setup_logger
from config.settings import (
    MODEL_PATH, 
    ANOMALY_THRESHOLD, 
    MODEL_CONTAMINATION,
    MODEL_N_ESTIMATORS
)

logger = setup_logger(__name__)


class AnomalyDetector:
    """
    Lightweight ML model for detecting anomalous network behavior
    Uses Isolation Forest for unsupervised anomaly detection
    """
    
    def __init__(self, model_path: Optional[Path] = None):
        """
        Initialize anomaly detector
        
        Args:
            model_path: Path to save/load model (uses default if None)
        """
        self.model_path = model_path or MODEL_PATH
        self.model: Optional[IsolationForest] = None
        self.feature_names = [
            'connections',
            'avg_packet_size',
            'tcp_count',
            'udp_count',
            'tcp_ratio',
            'udp_ratio'
        ]
        
        logger.info("AnomalyDetector initialized")
    
    def _extract_features(self, data: Dict) -> np.ndarray:
        """
        Extract feature vector from network data
        
        Args:
            data: Dictionary with network metrics
            
        Returns:
            Feature vector as numpy array
        """
        protocols = data.get('protocols', {})
        connections = data.get('connections', 0)
        
        features = [
            connections,
            data.get('avg_packet_size', 0),
            protocols.get('TCP', 0),
            protocols.get('UDP', 0),
            data.get('tcp_ratio', 0),
            data.get('udp_ratio', 0),
        ]
        
        return np.array(features).reshape(1, -1)
    
    def generate_training_data(self, n_samples: int = 1000) -> np.ndarray:
        """
        Generate simulated "normal" network behavior for training
        In production, this would use historical network data
        
        Args:
            n_samples: Number of training samples to generate
            
        Returns:
            Training data matrix
        """
        logger.info(f"Generating {n_samples} training samples")
        
        np.random.seed(42)  # Reproducibility
        
        # Simulate normal network behavior patterns
        training_data = []
        
        for _ in range(n_samples):
            # Normal connection count: 10-80 connections
            connections = np.random.randint(10, 80)
            
            # Normal packet size: 200-800 bytes
            avg_packet_size = np.random.randint(200, 800)
            
            # TCP typically dominates (60-90% of traffic)
            tcp_ratio = np.random.uniform(0.6, 0.9)
            tcp_count = int(connections * tcp_ratio)
            udp_count = connections - tcp_count
            udp_ratio = 1 - tcp_ratio
            
            sample = [
                connections,
                avg_packet_size,
                tcp_count,
                udp_count,
                tcp_ratio,
                udp_ratio
            ]
            
            training_data.append(sample)
        
        # Add some anomalous samples (contamination)
        n_anomalies = int(n_samples * MODEL_CONTAMINATION)
        for _ in range(n_anomalies):
            # Anomalous patterns
            connections = np.random.choice([
                np.random.randint(150, 300),  # Too many connections
                np.random.randint(1, 5)       # Too few connections
            ])
            
            avg_packet_size = np.random.choice([
                np.random.randint(1200, 1500),  # Large packets
                np.random.randint(50, 100)      # Tiny packets
            ])
            
            # Unusual protocol distribution
            tcp_ratio = np.random.uniform(0.1, 0.3)  # UDP-heavy (unusual)
            tcp_count = int(connections * tcp_ratio)
            udp_count = connections - tcp_count
            udp_ratio = 1 - tcp_ratio
            
            sample = [
                connections,
                avg_packet_size,
                tcp_count,
                udp_count,
                tcp_ratio,
                udp_ratio
            ]
            
            training_data.append(sample)
        
        return np.array(training_data)
    
    def train(self, training_data: Optional[np.ndarray] = None):
        """
        Train the Isolation Forest model
        
        Args:
            training_data: Training data matrix (generates if None)
        """
        if training_data is None:
            training_data = self.generate_training_data()
        
        logger.info(f"Training Isolation Forest with {len(training_data)} samples")
        
        self.model = IsolationForest(
            n_estimators=MODEL_N_ESTIMATORS,
            contamination=MODEL_CONTAMINATION,
            random_state=42,
            n_jobs=-1  # Use all CPU cores
        )
        
        self.model.fit(training_data)
        logger.info("Model training complete")
    
    def predict(self, data: Dict) -> Tuple[bool, float, int]:
        """
        Predict if network behavior is anomalous
        
        Args:
            data: Dictionary with network metrics
            
        Returns:
            Tuple of (is_anomaly, anomaly_score, threat_score)
            - is_anomaly: True if anomalous behavior detected
            - anomaly_score: Raw anomaly score from model (0-1, higher = more anomalous)
            - threat_score: User-friendly threat score (0-100)
        """
        if self.model is None:
            logger.error("Model not trained. Call train() first.")
            raise ValueError("Model not trained")
        
        features = self._extract_features(data)
        
        # Predict: -1 for anomaly, 1 for normal
        prediction = self.model.predict(features)[0]
        
        # Get anomaly score (lower = more anomalous)
        # decision_function returns negative values for anomalies
        decision_score = self.model.decision_function(features)[0]
        
        # Normalize to 0-1 range (higher = more anomalous)
        # Typical decision scores range from -0.5 to 0.5
        anomaly_score = max(0, min(1, (-decision_score + 0.5)))
        
        # Convert to 0-100 threat score
        threat_score = int(anomaly_score * 100)
        
        # Determine if anomaly based on threshold
        is_anomaly = anomaly_score > ANOMALY_THRESHOLD
        
        logger.debug(f"Prediction: anomaly={is_anomaly}, score={anomaly_score:.3f}, threat={threat_score}")
        
        return is_anomaly, anomaly_score, threat_score
    
    def save_model(self, path: Optional[Path] = None):
        """
        Save trained model to disk
        
        Args:
            path: Path to save model (uses default if None)
        """
        if self.model is None:
            logger.error("No model to save")
            return
        
        save_path = path or self.model_path
        save_path.parent.mkdir(parents=True, exist_ok=True)
        
        joblib.dump(self.model, save_path)
        logger.info(f"Model saved to {save_path}")
    
    def load_model(self, path: Optional[Path] = None) -> bool:
        """
        Load trained model from disk
        
        Args:
            path: Path to load model from (uses default if None)
            
        Returns:
            True if model loaded successfully
        """
        load_path = path or self.model_path
        
        if not load_path.exists():
            logger.warning(f"Model file not found at {load_path}")
            return False
        
        try:
            self.model = joblib.load(load_path)
            logger.info(f"Model loaded from {load_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False


def train_and_save_model():
    """
    Utility function to train and save a new model
    Useful for initial setup or model updates
    """
    logger.info("Training new anomaly detection model")
    
    detector = AnomalyDetector()
    detector.train()
    detector.save_model()
    
    logger.info("Model training and saving complete")
    
    # Test the model
    test_data = {
        'connections': 45,
        'avg_packet_size': 512,
        'protocols': {'TCP': 30, 'UDP': 15},
        'tcp_ratio': 0.67,
        'udp_ratio': 0.33
    }
    
    is_anomaly, score, threat = detector.predict(test_data)
    logger.info(f"Test prediction: anomaly={is_anomaly}, threat_score={threat}")


if __name__ == "__main__":
    # Train model when run directly
    train_and_save_model()
