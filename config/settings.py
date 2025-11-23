"""
Threat Shield Pro - Configuration Management
Central configuration for all application settings
"""

import os
from pathlib import Path

# Project Root
PROJECT_ROOT = Path(__file__).parent.parent

# API Server Configuration
API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "8000"))
API_BASE_URL = f"http://{API_HOST}:{API_PORT}"

# Security Settings
API_KEY = os.getenv("THREAT_SHIELD_API_KEY", "threat-shield-dev-key")
ENABLE_HTTPS = os.getenv("ENABLE_HTTPS", "false").lower() == "true"

# ML Model Configuration
MODEL_PATH = PROJECT_ROOT / "models" / "trained_model.pkl"
ANOMALY_THRESHOLD = 0.6  # Anomaly score threshold (0-1)
MODEL_CONTAMINATION = 0.1  # Expected percentage of anomalies in training data
MODEL_N_ESTIMATORS = 100  # Number of trees in Isolation Forest

# Network Monitoring Configuration
MONITORING_INTERVAL = 5  # Seconds between network checks
MAX_CONNECTIONS_NORMAL = 100  # Baseline for normal connection count
SCAN_TIMEOUT = 30  # Maximum scan duration in seconds

# Resource Limits
MAX_CPU_PERCENT = 5.0  # Alert if app exceeds this CPU usage
MAX_MEMORY_MB = 50  # Alert if app exceeds this memory usage

# Logging Configuration
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FILE = PROJECT_ROOT / "logs" / "threat_shield.log"
LOG_MAX_BYTES = 10 * 1024 * 1024  # 10MB
LOG_BACKUP_COUNT = 5

# UI Configuration
UI_REFRESH_INTERVAL = 30000  # Milliseconds (30 seconds)
UI_THEME = "clam"  # Tkinter theme

# Threat Intelligence
KNOWN_MALICIOUS_IPS = [
    "192.0.2.1",  # Example malicious IP (TEST-NET-1)
    "198.51.100.1",  # Example malicious IP (TEST-NET-2)
    "203.0.113.1",  # Example malicious IP (TEST-NET-3)
]

KNOWN_MALICIOUS_DOMAINS = [
    "malicious-example.com",
    "phishing-test.net",
    "malware-download.org",
]

# Security Recommendations Database
SECURITY_RECOMMENDATIONS = [
    "Enable two-factor authentication on all critical accounts",
    "Update your operating system and applications regularly",
    "Use a password manager with unique passwords for each service",
    "Be cautious of unsolicited emails and verify sender addresses",
    "Regularly backup important data to an offline location",
    "Review app permissions and revoke unnecessary access",
    "Enable firewall protection on your system",
    "Avoid using public Wi-Fi for sensitive transactions",
    "Monitor your credit reports for unusual activity",
    "Use encrypted messaging apps for sensitive communications",
]
