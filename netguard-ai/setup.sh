#!/bin/bash
# NetGuard AI - Automated Setup Script
# This script sets up the complete NetGuard AI platform

set -e

echo "🛡️  NetGuard AI - Intelligent Network Security Platform"
echo "=================================================="
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_section() {
    echo -e "${BLUE}[SECTION]${NC} $1"
}

# Check if running as root for network capabilities
check_permissions() {
    print_section "Checking permissions..."
    
    if [[ $EUID -eq 0 ]]; then
        print_warning "Running as root. This is required for network packet capture."
    else
        print_warning "Not running as root. Some network features may require sudo."
    fi
}

# Check system requirements
check_requirements() {
    print_section "Checking system requirements..."
    
    # Check Python version
    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
        print_status "Python version: $PYTHON_VERSION"
        
        # Check if Python 3.11+
        if python3 -c "import sys; exit(0 if sys.version_info >= (3, 11) else 1)"; then
            print_status "Python version is compatible"
        else
            print_error "Python 3.11+ is required. Current version: $PYTHON_VERSION"
            exit 1
        fi
    else
        print_error "Python 3 is not installed"
        exit 1
    fi
    
    # Check pip
    if command -v pip &> /dev/null || command -v pip3 &> /dev/null; then
        print_status "pip is available"
    else
        print_error "pip is not installed"
        exit 1
    fi
    
    # Check Docker (optional)
    if command -v docker &> /dev/null; then
        print_status "Docker is available"
        DOCKER_AVAILABLE=true
    else
        print_warning "Docker is not installed. Manual setup will be used."
        DOCKER_AVAILABLE=false
    fi
    
    # Check Docker Compose (optional)
    if command -v docker-compose &> /dev/null; then
        print_status "Docker Compose is available"
        DOCKER_COMPOSE_AVAILABLE=true
    else
        print_warning "Docker Compose is not installed."
        DOCKER_COMPOSE_AVAILABLE=false
    fi
}

# Install system dependencies
install_system_deps() {
    print_section "Installing system dependencies..."
    
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        # Linux
        if command -v apt-get &> /dev/null; then
            print_status "Installing Ubuntu/Debian dependencies..."
            sudo apt-get update
            sudo apt-get install -y python3-dev libpcap-dev tcpdump net-tools curl wget
        elif command -v yum &> /dev/null; then
            print_status "Installing RHEL/CentOS dependencies..."
            sudo yum install -y python3-devel libpcap-devel tcpdump net-tools curl wget
        elif command -v dnf &> /dev/null; then
            print_status "Installing Fedora dependencies..."
            sudo dnf install -y python3-devel libpcap-devel tcpdump net-tools curl wget
        else
            print_warning "Unknown Linux distribution. Please install libpcap-dev manually."
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        # macOS
        print_status "Installing macOS dependencies..."
        if command -v brew &> /dev/null; then
            brew install libpcap
        else
            print_warning "Homebrew not found. Please install libpcap manually."
        fi
    elif [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "cygwin" ]]; then
        # Windows
        print_warning "Windows detected. Please ensure Npcap is installed from https://nmap.org/npcap/"
    fi
}

# Create directory structure
create_directories() {
    print_section "Creating directory structure..."
    
    directories=(
        "data"
        "logs"
        "models"
        "processed"
        "config"
    )
    
    for dir in "${directories[@]}"; do
        if [ ! -d "$dir" ]; then
            mkdir -p "$dir"
            print_status "Created directory: $dir"
        fi
    done
}

# Install Python dependencies
install_python_deps() {
    print_section "Installing Python dependencies..."
    
    # Create virtual environment
    if [ ! -d "venv" ]; then
        print_status "Creating virtual environment..."
        python3 -m venv venv
    fi
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Upgrade pip
    pip install --upgrade pip
    
    # Install requirements
    print_status "Installing Python packages..."
    pip install -r requirements.txt
    
    print_status "Python dependencies installed successfully"
}

# Initialize database
init_database() {
    print_section "Initializing database..."
    
    source venv/bin/activate
    
    python3 -c "
import asyncio
import sys
import os
sys.path.append('.')
from database.db_manager import DatabaseManager

async def init():
    try:
        db = DatabaseManager()
        await db.initialize()
        print('✅ Database initialized successfully')
    except Exception as e:
        print(f'❌ Database initialization failed: {e}')

asyncio.run(init())
"
}

# Copy and prepare ML models
prepare_models() {
    print_section "Preparing ML models..."
    
    # Check if original models exist
    if [ -f "../models/anomaly_model.joblib" ] && [ -f "../processed/preprocessor.joblib" ]; then
        print_status "Copying existing models..."
        cp ../models/anomaly_model.joblib models/
        cp ../processed/preprocessor.joblib processed/
        print_status "Original models copied successfully"
    else
        print_warning "Original models not found. Training new models..."
        
        # Check if training data exists
        if [ -f "../data/UNSW_NB15_training-set.csv" ]; then
            source venv/bin/activate
            python3 ml_pipeline/enhanced_training.py
            print_status "New models trained successfully"
        else
            print_warning "Training data not found. Models will be trained when data becomes available."
        fi
    fi
}

# Create configuration files
create_config() {
    print_section "Creating configuration files..."
    
    # Create .env file if it doesn't exist
    if [ ! -f ".env" ]; then
        cat > .env << EOF
# NetGuard AI Configuration

# Database Configuration
DATABASE_URL=sqlite:///data/netguard.db
REDIS_URL=redis://localhost:6379

# Security Settings
SECRET_KEY=netguard-ai-secret-key-change-in-production
ALGORITHM=HS256

# Network Interface
NETWORK_INTERFACE=auto

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/netguard.log

# Features
ENABLE_AUTO_RESPONSE=true
ENABLE_THREAT_INTEL=true
ENABLE_BEHAVIOR_ANALYSIS=true

# Threat Intelligence APIs (Optional - add your keys)
# OTX_API_KEY=your-otx-api-key
# VIRUSTOTAL_API_KEY=your-vt-api-key
# SHODAN_API_KEY=your-shodan-api-key
EOF
        print_status "Configuration file created: .env"
    else
        print_status "Configuration file already exists: .env"
    fi
}

# Docker setup
docker_setup() {
    if [[ "$DOCKER_AVAILABLE" == true ]] && [[ "$DOCKER_COMPOSE_AVAILABLE" == true ]]; then
        print_section "Setting up Docker environment..."
        
        print_status "Building Docker images..."
        docker-compose build
        
        print_status "Starting services..."
        docker-compose up -d
        
        print_status "Waiting for services to be ready..."
        sleep 30
        
        # Check if services are running
        if docker-compose ps | grep -q "Up"; then
            print_status "Docker services are running successfully"
            return 0
        else
            print_error "Some Docker services failed to start"
            return 1
        fi
    else
        return 1
    fi
}

# Manual setup
manual_setup() {
    print_section "Setting up manual environment..."
    
    install_system_deps
    create_directories
    install_python_deps
    init_database
    prepare_models
    create_config
    
    print_status "Manual setup completed successfully"
}

# Start the platform
start_platform() {
    print_section "Starting NetGuard AI platform..."
    
    if [[ "$DOCKER_AVAILABLE" == true ]] && [[ "$DOCKER_COMPOSE_AVAILABLE" == true ]]; then
        if docker-compose ps | grep -q "Up"; then
            print_status "Platform is already running via Docker"
            return 0
        fi
    fi
    
    # Start manually
    source venv/bin/activate
    
    print_status "Starting NetGuard AI API server..."
    nohup uvicorn api.main:app --host 0.0.0.0 --port 8000 > logs/api.log 2>&1 &
    API_PID=$!
    
    print_status "API server started with PID: $API_PID"
    
    # Wait a moment for the server to start
    sleep 5
    
    # Check if server is responding
    if curl -s http://localhost:8000/api/v1/health > /dev/null; then
        print_status "API server is responding successfully"
    else
        print_error "API server failed to start properly"
        return 1
    fi
}

# Display final information
show_info() {
    print_section "Setup Complete! 🎉"
    echo ""
    echo "NetGuard AI is now running and ready to protect your network!"
    echo ""
    echo "🌐 Access Points:"
    echo "   • Main Dashboard: http://localhost:8000/dashboard"
    echo "   • API Documentation: http://localhost:8000/docs"
    echo "   • Health Check: http://localhost:8000/api/v1/health"
    echo ""
    echo "📊 Monitoring:"
    echo "   • Logs: tail -f logs/api.log"
    echo "   • Status: curl http://localhost:8000/api/v1/health"
    echo ""
    echo "🛠️  Next Steps:"
    echo "   1. Configure threat intelligence API keys in .env"
    echo "   2. Customize response rules via the API"
    echo "   3. Set up your network interface for monitoring"
    echo "   4. Review the dashboard for real-time insights"
    echo ""
    echo "📚 Documentation: See README.md for detailed usage instructions"
    echo ""
    print_status "Happy threat hunting! 🛡️"
}

# Main execution
main() {
    echo "Starting NetGuard AI setup..."
    echo ""
    
    check_permissions
    check_requirements
    
    # Try Docker setup first, fall back to manual
    if docker_setup; then
        print_status "Docker setup completed successfully"
    else
        print_warning "Docker setup failed or unavailable. Using manual setup..."
        manual_setup
        start_platform
    fi
    
    show_info
}

# Run main function
main "$@"