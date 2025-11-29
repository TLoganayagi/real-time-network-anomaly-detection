"""
Test script to check if imports are working
"""
import os
import sys

# Add current directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

print("🔍 Testing NetGuard AI imports...")
print(f"📂 Current directory: {current_dir}")
print(f"🐍 Python path: {sys.path[:3]}...")  # Show first 3 entries

# Test if directories exist
api_dir = os.path.join(current_dir, 'api')
main_file = os.path.join(api_dir, 'main.py')

print(f"📁 API directory exists: {os.path.exists(api_dir)}")
print(f"📄 main.py exists: {os.path.exists(main_file)}")

# Test imports
try:
    print("🔄 Testing import of api.main...")
    from api.main import app
    print("✅ Successfully imported api.main.app")
    print(f"🎯 App type: {type(app)}")
except ImportError as e:
    print(f"❌ Import failed: {e}")

    # Try alternative import
    try:
        print("🔄 Trying alternative import method...")
        import importlib.util
        spec = importlib.util.spec_from_file_location("main", main_file)
        main_module = importlib.util.module_from_spec(spec)
        sys.modules["main"] = main_module
        spec.loader.exec_module(main_module)
        app = main_module.app
        print("✅ Alternative import successful")
        print(f"🎯 App type: {type(app)}")
    except Exception as e2:
        print(f"❌ Alternative import also failed: {e2}")

print("\n🎉 Import test completed!")
