"""
Threat Shield Pro - Threat Intelligence Module
Threat detection logic and security recommendations
"""

import hashlib
import random
from typing import Dict, List, Tuple
from datetime import datetime
from src.logger import setup_logger
from config.settings import (
    KNOWN_MALICIOUS_IPS,
    KNOWN_MALICIOUS_DOMAINS,
    SECURITY_RECOMMENDATIONS
)

logger = setup_logger(__name__)


class ThreatIntelligence:
    """
    Manages threat detection and security recommendations
    """
    
    def __init__(self):
        """Initialize threat intelligence database"""
        self.malicious_ips = set(KNOWN_MALICIOUS_IPS)
        self.malicious_domains = set(KNOWN_MALICIOUS_DOMAINS)
        self.recommendations = SECURITY_RECOMMENDATIONS
        self.last_recommendation_index = 0
        
        logger.info("ThreatIntelligence initialized")
    
    def check_ip_reputation(self, ip_address: str) -> Tuple[bool, str]:
        """
        Check if IP address is known to be malicious
        
        Args:
            ip_address: IP address to check
            
        Returns:
            Tuple of (is_malicious, reason)
        """
        if ip_address in self.malicious_ips:
            logger.warning(f"Malicious IP detected: {ip_address}")
            return True, "Known malicious IP address"
        
        return False, "IP reputation clean"
    
    def check_domain_reputation(self, domain: str) -> Tuple[bool, str]:
        """
        Check if domain is known to be malicious
        
        Args:
            domain: Domain name to check
            
        Returns:
            Tuple of (is_malicious, reason)
        """
        if domain in self.malicious_domains:
            logger.warning(f"Malicious domain detected: {domain}")
            return True, "Known phishing/malware domain"
        
        return False, "Domain reputation clean"
    
    def calculate_threat_score(
        self,
        anomaly_score: float,
        connection_count: int,
        has_malicious_ips: bool = False
    ) -> int:
        """
        Calculate overall threat score based on multiple factors
        
        Args:
            anomaly_score: ML model anomaly score (0-1)
            connection_count: Number of active connections
            has_malicious_ips: Whether malicious IPs were detected
            
        Returns:
            Threat score (0-100)
        """
        # Base score from ML model
        score = anomaly_score * 70
        
        # Add points for high connection count
        if connection_count > 100:
            score += 15
        elif connection_count > 150:
            score += 25
        
        # Major penalty for known malicious IPs
        if has_malicious_ips:
            score += 30
        
        # Cap at 100
        return min(int(score), 100)
    
    def get_recommendation(self, threat_score: int = 0) -> str:
        """
        Get a security recommendation
        Rotates through recommendations, with context based on threat level
        
        Args:
            threat_score: Current threat score (0-100)
            
        Returns:
            Security recommendation string
        """
        # For high threat scores, prioritize urgent recommendations
        if threat_score > 70:
            urgent_recommendations = [
                "Disconnect from untrusted networks immediately",
                "Run a full system antivirus scan",
                "Check for unauthorized access to your accounts",
                "Review recent network activity for suspicious connections"
            ]
            return random.choice(urgent_recommendations)
        
        # Otherwise, rotate through general recommendations
        recommendation = self.recommendations[self.last_recommendation_index]
        self.last_recommendation_index = (self.last_recommendation_index + 1) % len(self.recommendations)
        
        return recommendation
    
    def check_dark_web_exposure(self, identifier: str) -> Dict:
        """
        Simulate dark web exposure check
        In production, this would query a real breach database API
        
        Args:
            identifier: Hashed email or username
            
        Returns:
            Dictionary with exposure status and details
        """
        # Simulate API call delay
        logger.info(f"Checking dark web exposure for identifier: {identifier[:16]}...")
        
        # Deterministic "random" based on hash
        hash_value = int(hashlib.md5(identifier.encode()).hexdigest(), 16)
        is_exposed = (hash_value % 3) == 0  # ~33% exposure rate for demo
        
        if is_exposed:
            # Simulate breach details
            possible_breaches = [
                "LinkedIn Data Breach (2021)",
                "Facebook Data Leak (2019)",
                "Adobe Breach (2013)",
                "Yahoo Breach (2014)",
                "Dropbox Breach (2012)"
            ]
            
            num_breaches = (hash_value % 3) + 1
            breaches = random.sample(possible_breaches, min(num_breaches, len(possible_breaches)))
            
            result = {
                "exposed": True,
                "breach_count": len(breaches),
                "breaches": breaches,
                "recommendation": "Change passwords for affected services and enable 2FA"
            }
            
            logger.warning(f"Dark web exposure detected: {len(breaches)} breaches")
        else:
            result = {
                "exposed": False,
                "breach_count": 0,
                "breaches": [],
                "recommendation": "No exposure detected. Continue monitoring regularly."
            }
            
            logger.info("No dark web exposure detected")
        
        return result
    
    def get_threat_summary(self, threat_score: int, is_anomaly: bool) -> str:
        """
        Get human-readable threat summary
        
        Args:
            threat_score: Threat score (0-100)
            is_anomaly: Whether anomaly was detected
            
        Returns:
            Threat summary string
        """
        if threat_score >= 70:
            return "⚠️ HIGH THREAT - Immediate action recommended"
        elif threat_score >= 40:
            return "⚡ MODERATE THREAT - Monitor closely"
        elif is_anomaly:
            return "ℹ️ MINOR ANOMALY - Unusual activity detected"
        else:
            return "✓ SECURE - No threats detected"


# Singleton instance
_threat_intel_instance = None


def get_threat_intelligence() -> ThreatIntelligence:
    """
    Get or create the singleton ThreatIntelligence instance
    
    Returns:
        ThreatIntelligence instance
    """
    global _threat_intel_instance
    if _threat_intel_instance is None:
        _threat_intel_instance = ThreatIntelligence()
    return _threat_intel_instance
