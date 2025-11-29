"""
Simple startup script for NetGuard AI
"""
import os
import sys

# Add current directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

# Also add the api directory to path for better module resolution
api_dir = os.path.join(current_dir, 'api')
if api_dir not in sys.path:
    sys.path.insert(0, api_dir)

if __name__ == "__main__":
    import uvicorn

    # Try importing with different methods
    try:
        from api.main import app
    except ImportError:
        try:
            # Alternative import method
            import importlib.util
            spec = importlib.util.spec_from_file_location("main", os.path.join(current_dir, "api", "main.py"))
            main_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(main_module)
            app = main_module.app
        except Exception as e:
            print(f"❌ Failed to import api.main: {e}")
            print("📂 Current directory:", current_dir)
            print("🔍 API directory exists:", os.path.exists(os.path.join(current_dir, "api")))
            print("🔍 main.py exists:", os.path.exists(os.path.join(current_dir, "api", "main.py")))
            sys.exit(1)

    print("🚀 Starting NetGuard AI...")
    print(f"📂 Working directory: {current_dir}")
    print("🌐 Server will be available at: http://127.0.0.1:8080")
    print("📊 Dashboard: http://127.0.0.1:8080/dashboard")
    print("📚 API Docs: http://127.0.0.1:8080/docs")
    print()

    uvicorn.run(
        "api.main:app",
        host="127.0.0.1",
        port=8080,
        reload=True,
        log_level="info"
    )
