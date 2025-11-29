"""
Simple test to check the NetGuard AI API
"""
import asyncio
import sys
import os

# Add the project root to Python path
sys.path.insert(0, os.path.abspath('.'))

from api.main import app
from fastapi.testclient import TestClient

def test_basic():
    """Test basic functionality"""
    try:
        # Create test client
        client = TestClient(app)

        print("🔧 Testing NetGuard AI API...")

        # Test health endpoint
        print("📋 Testing health endpoint...")
        response = client.get("/api/v1/health")

        print(f"Status Code: {response.status_code}")
        if response.status_code == 200:
            print(f"Response: {response.json()}")
            print("✅ Health endpoint working!")
        else:
            print(f"❌ Health endpoint failed: {response.text}")

        # Test status endpoint
        print("📋 Testing status endpoint...")
        response = client.get("/api/v1/status")
        print(f"Status Code: {response.status_code}")
        if response.status_code == 200:
            print(f"Response: {response.json()}")
            print("✅ Status endpoint working!")
        else:
            print(f"❌ Status endpoint failed: {response.text}")

        print("🎉 API tests completed!")

    except Exception as e:
        print(f"❌ Test failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_basic()
