"""
Quick Start Script for Threat Shield Pro
Trains the ML model and starts the backend server
"""

import sys
import subprocess
from pathlib import Path

def main():
    print("=" * 60)
    print("🛡️  THREAT SHIELD PRO - QUICK START")
    print("=" * 60)
    print()
    
    # Train model
    print("Step 1/2: Training ML model...")
    print("-" * 60)
    
    model_script = Path("models/anomaly_detector.py")
    if not model_script.exists():
        print("❌ Error: anomaly_detector.py not found!")
        sys.exit(1)
    
    result = subprocess.run([sys.executable, str(model_script)])
    
    if result.returncode != 0:
        print("❌ Model training failed!")
        sys.exit(1)
    
    print()
    print("✅ Model training complete!")
    print()
    
    # Start backend
    print("Step 2/2: Starting backend server...")
    print("-" * 60)
    print()
    print("Backend will start at: http://127.0.0.1:8000")
    print("API Documentation: http://127.0.0.1:8000/docs")
    print()
    print("To launch the desktop app, open a NEW terminal and run:")
    print("  python frontend/app.py")
    print()
    print("-" * 60)
    print()
    
    backend_script = Path("backend/main.py")
    if not backend_script.exists():
        print("❌ Error: backend/main.py not found!")
        sys.exit(1)
    
    # Start backend (this will block)
    subprocess.run([sys.executable, str(backend_script)])

if __name__ == "__main__":
    main()
