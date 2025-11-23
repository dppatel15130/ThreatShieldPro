"""
Test Script for Threat Shield Pro API
Tests all three core endpoints
"""

import requests
import hashlib
import json
from datetime import datetime

# Configuration
API_BASE_URL = "http://127.0.0.1:8000"
API_KEY = "threat-shield-dev-key"

def print_section(title):
    """Print formatted section header"""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def test_health_check():
    """Test health check endpoint"""
    print_section("Testing Health Check")
    
    url = f"{API_BASE_URL}/health"
    
    try:
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        
        data = response.json()
        print(f"✅ Health Check: {data['status']}")
        print(f"   ML Model Loaded: {data['ml_model_loaded']}")
        return True
    except Exception as e:
        print(f"❌ Health check failed: {e}")
        return False

def test_scan_endpoint():
    """Test network scan endpoint"""
    print_section("Testing Scan Endpoint")
    
    url = f"{API_BASE_URL}/api/scan"
    headers = {
        "X-API-Key": API_KEY,
        "Content-Type": "application/json"
    }
    
    # Test case 1: Normal traffic
    print("\n📊 Test Case 1: Normal Network Traffic")
    data = {
        "connections": 45,
        "avg_packet_size": 512,
        "protocols": {"TCP": 30, "UDP": 15}
    }
    
    try:
        response = requests.post(url, headers=headers, json=data, timeout=5)
        response.raise_for_status()
        
        result = response.json()
        print(f"   Threat Score: {result['threat_score']}/100")
        print(f"   Anomaly Detected: {result['is_anomaly']}")
        print(f"   Status: {result['threat_summary']}")
        print(f"   Recommendation: {result['recommendation'][:60]}...")
        print("✅ Normal traffic test passed")
    except Exception as e:
        print(f"❌ Normal traffic test failed: {e}")
        return False
    
    # Test case 2: Suspicious traffic (many connections)
    print("\n📊 Test Case 2: Suspicious Network Traffic")
    data = {
        "connections": 200,
        "avg_packet_size": 1400,
        "protocols": {"TCP": 50, "UDP": 150}
    }
    
    try:
        response = requests.post(url, headers=headers, json=data, timeout=5)
        response.raise_for_status()
        
        result = response.json()
        print(f"   Threat Score: {result['threat_score']}/100")
        print(f"   Anomaly Detected: {result['is_anomaly']}")
        print(f"   Status: {result['threat_summary']}")
        print("✅ Suspicious traffic test passed")
    except Exception as e:
        print(f"❌ Suspicious traffic test failed: {e}")
        return False
    
    return True

def test_recommendation_endpoint():
    """Test recommendation endpoint"""
    print_section("Testing Recommendation Endpoint")
    
    url = f"{API_BASE_URL}/api/recommendation"
    headers = {"X-API-Key": API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=5)
        response.raise_for_status()
        
        result = response.json()
        print(f"📝 Recommendation: {result['recommendation']}")
        print(f"   Timestamp: {result['timestamp']}")
        print("✅ Recommendation test passed")
        return True
    except Exception as e:
        print(f"❌ Recommendation test failed: {e}")
        return False

def test_data_check_endpoint():
    """Test dark web exposure check endpoint"""
    print_section("Testing Data Check Endpoint")
    
    url = f"{API_BASE_URL}/api/data_check"
    headers = {
        "X-API-Key": API_KEY,
        "Content-Type": "application/json"
    }
    
    # Create a test hash
    test_email = "test@example.com"
    identifier = hashlib.md5(test_email.encode()).hexdigest()
    
    data = {"identifier": identifier}
    
    try:
        response = requests.post(url, headers=headers, json=data, timeout=5)
        response.raise_for_status()
        
        result = response.json()
        print(f"🔍 Checking: {test_email}")
        print(f"   Exposed: {result['exposed']}")
        print(f"   Breach Count: {result['breach_count']}")
        if result['breaches']:
            print(f"   Breaches: {', '.join(result['breaches'])}")
        print(f"   Recommendation: {result['recommendation'][:60]}...")
        print("✅ Data check test passed")
        return True
    except Exception as e:
        print(f"❌ Data check test failed: {e}")
        return False

def main():
    """Run all tests"""
    print("\n" + "=" * 70)
    print("  🛡️  THREAT SHIELD PRO - API TEST SUITE")
    print("=" * 70)
    print(f"\n  Testing API at: {API_BASE_URL}")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Check if backend is running
    try:
        requests.get(f"{API_BASE_URL}/", timeout=2)
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Cannot connect to backend server!")
        print("\n   Please start the backend first:")
        print("   python backend/main.py")
        print("\n   Or use the quick start script:")
        print("   python start.py")
        return
    
    # Run tests
    results = []
    results.append(("Health Check", test_health_check()))
    results.append(("Scan Endpoint", test_scan_endpoint()))
    results.append(("Recommendation Endpoint", test_recommendation_endpoint()))
    results.append(("Data Check Endpoint", test_data_check_endpoint()))
    
    # Summary
    print_section("Test Summary")
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"  {status}  {test_name}")
    
    print(f"\n  Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n  🎉 All tests passed! API is working correctly.")
    else:
        print("\n  ⚠️  Some tests failed. Check the output above for details.")
    
    print("\n" + "=" * 70 + "\n")

if __name__ == "__main__":
    main()
