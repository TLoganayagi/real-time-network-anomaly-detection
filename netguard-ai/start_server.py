"""
NetGuard AI - Simple launcher script
Run this to start the NetGuard AI platform
"""

import sys
import os
import uvicorn

# Add the current directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

# Set environment variable for better module resolution
os.environ['PYTHONPATH'] = current_dir

if __name__ == "__main__":
    print("Starting NetGuard AI - Intelligent Network Security Platform")
    print("=" * 60)
    print(f"Working directory: {current_dir}")
    print("Server will be available at: http://127.0.0.1:8080")
    print("Dashboard: http://127.0.0.1:8080/dashboard")
    print("API Docs: http://127.0.0.1:8080/docs")
    print()

    # Verify that the api module exists
    api_path = os.path.join(current_dir, 'api', 'main.py')
    if not os.path.exists(api_path):
        print(f"Error: Could not find api/main.py at {api_path}")
        sys.exit(1)

    # Import and start the FastAPI app
    try:
        uvicorn.run(
            "api.main:app",
            host="127.0.0.1",
            port=8080,
            reload=True,
            reload_dirs=[current_dir],
            log_level="info"
        )
    except Exception as e:
        print(f"Failed to start NetGuard AI: {e}")
        print("Please check that all dependencies are installed correctly.")
        print("Try running: pip install -r requirements.txt")
        sys.exit(1)
