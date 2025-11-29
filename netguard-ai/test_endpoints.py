"""
Quick test script to check if API endpoints are working
"""
import requests
import json

BASE_URL = "http://127.0.0.1:8080"

def test_endpoint(endpoint, description):
    """Test a single endpoint"""
    try:
        response = requests.get(f"{BASE_URL}{endpoint}", timeout=5)
        print(f"✅ {description}: {response.status_code}")
        if response.status_code == 200:
            print(f"   Response: {json.dumps(response.json(), indent=2)}")
        else:
            print(f"   Error: {response.text}")
        print()
    except Exception as e:
        print(f"❌ {description}: Failed - {e}")
        print()

if __name__ == "__main__":
    print("🔍 Testing NetGuard AI API Endpoints")
    print("=" * 40)

    endpoints = [
        ("/api/v1/health", "Health Check"),
        ("/api/v1/status", "System Status"),
        ("/api/v1/analytics/risk-score", "Risk Score"),
    ]

    for endpoint, description in endpoints:
        test_endpoint(endpoint, description)

    print("🎉 API endpoint testing completed!")
