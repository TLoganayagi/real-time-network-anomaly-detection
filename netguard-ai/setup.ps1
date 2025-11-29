# NetGuard AI - Windows Setup Script
# PowerShell script for setting up NetGuard AI on Windows

param(
    [switch]$Docker,
    [switch]$Manual,
    [switch]$Help
)

# Colors for output
$colors = @{
    Red = "Red"
    Green = "Green"
    Yellow = "Yellow"
    Blue = "Blue"
    White = "White"
}

function Write-Status {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor $colors.Green
}

function Write-Warning {
    param([string]$Message)
    Write-Host "[WARNING] $Message" -ForegroundColor $colors.Yellow
}

function Write-Error {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor $colors.Red
}

function Write-Section {
    param([string]$Message)
    Write-Host "`n[SECTION] $Message" -ForegroundColor $colors.Blue
}

function Show-Help {
    Write-Host @"
🛡️  NetGuard AI - Intelligent Network Security Platform
=======================================================

Usage: .\setup.ps1 [options]

Options:
  -Docker    Use Docker for setup (recommended)
  -Manual    Use manual setup
  -Help      Show this help message

Examples:
  .\setup.ps1 -Docker    # Setup with Docker
  .\setup.ps1 -Manual    # Manual setup
  .\setup.ps1            # Interactive setup

Requirements:
  - Windows 10/11 or Windows Server 2019+
  - PowerShell 5.1 or later
  - Administrator privileges (for network capture)
  - Python 3.11+ (for manual setup)
  - Docker Desktop (for Docker setup)

"@ -ForegroundColor $colors.White
}

function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Requirements {
    Write-Section "Checking system requirements..."
    
    # Check PowerShell version
    $psVersion = $PSVersionTable.PSVersion
    Write-Status "PowerShell version: $psVersion"
    
    if ($psVersion.Major -lt 5) {
        Write-Error "PowerShell 5.1 or later is required"
        exit 1
    }
    
    # Check if running as administrator
    if (Test-Administrator) {
        Write-Status "Running with administrator privileges"
    } else {
        Write-Warning "Not running as administrator. Some network features may not work."
        Write-Host "Please run PowerShell as Administrator for full functionality."
        $continue = Read-Host "Continue anyway? (y/N)"
        if ($continue -ne "y" -and $continue -ne "Y") {
            exit 1
        }
    }
    
    # Check Python (for manual setup)
    try {
        $pythonVersion = python --version 2>$null
        if ($pythonVersion) {
            Write-Status "Python found: $pythonVersion"
            $global:PythonAvailable = $true
            
            # Check Python version
            $version = python -c "import sys; print('.'.join(map(str, sys.version_info[:2])))" 2>$null
            if ([Version]$version -ge [Version]"3.11") {
                Write-Status "Python version is compatible"
            } else {
                Write-Warning "Python 3.11+ recommended. Current: $version"
            }
        }
    } catch {
        Write-Warning "Python not found in PATH"
        $global:PythonAvailable = $false
    }
    
    # Check Docker
    try {
        $dockerVersion = docker --version 2>$null
        if ($dockerVersion) {
            Write-Status "Docker found: $dockerVersion"
            $global:DockerAvailable = $true
        }
    } catch {
        Write-Warning "Docker not found"
        $global:DockerAvailable = $false
    }
    
    # Check Docker Compose
    try {
        $composeVersion = docker-compose --version 2>$null
        if ($composeVersion) {
            Write-Status "Docker Compose found: $composeVersion"
            $global:DockerComposeAvailable = $true
        }
    } catch {
        Write-Warning "Docker Compose not found"
        $global:DockerComposeAvailable = $false
    }
    
    # Check Npcap
    $npcapPath = "C:\Windows\System32\Npcap"
    if (Test-Path $npcapPath) {
        Write-Status "Npcap is installed"
    } else {
        Write-Warning "Npcap not found. Please install from https://nmap.org/npcap/"
        Write-Host "Npcap is required for network packet capture functionality."
    }
}

function Install-PythonDeps {
    Write-Section "Installing Python dependencies..."
    
    # Check if virtual environment exists
    if (-not (Test-Path "venv")) {
        Write-Status "Creating virtual environment..."
        python -m venv venv
    }
    
    # Activate virtual environment
    Write-Status "Activating virtual environment..."
    & ".\venv\Scripts\Activate.ps1"
    
    # Upgrade pip
    Write-Status "Upgrading pip..."
    python -m pip install --upgrade pip
    
    # Install requirements
    Write-Status "Installing Python packages..."
    pip install -r requirements.txt
    
    Write-Status "Python dependencies installed successfully"
}

function New-Directories {
    Write-Section "Creating directory structure..."
    
    $directories = @("data", "logs", "models", "processed", "config")
    
    foreach ($dir in $directories) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-Status "Created directory: $dir"
        }
    }
}

function Initialize-Database {
    Write-Section "Initializing database..."
    
    # Activate virtual environment
    & ".\venv\Scripts\Activate.ps1"
    
    $initScript = @"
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
"@
    
    $initScript | python
}

function Copy-Models {
    Write-Section "Preparing ML models..."
    
    # Check if original models exist
    if ((Test-Path "..\models\anomaly_model.joblib") -and (Test-Path "..\processed\preprocessor.joblib")) {
        Write-Status "Copying existing models..."
        Copy-Item "..\models\anomaly_model.joblib" "models\" -Force
        Copy-Item "..\processed\preprocessor.joblib" "processed\" -Force
        Write-Status "Original models copied successfully"
    } else {
        Write-Warning "Original models not found. Training new models..."
        
        if (Test-Path "..\data\UNSW_NB15_training-set.csv") {
            & ".\venv\Scripts\Activate.ps1"
            python ml_pipeline\enhanced_training.py
            Write-Status "New models trained successfully"
        } else {
            Write-Warning "Training data not found. Models will be trained when data becomes available."
        }
    }
}

function New-Config {
    Write-Section "Creating configuration files..."
    
    if (-not (Test-Path ".env")) {
        $envContent = @"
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
"@
        
        $envContent | Out-File -FilePath ".env" -Encoding UTF8
        Write-Status "Configuration file created: .env"
    } else {
        Write-Status "Configuration file already exists: .env"
    }
}

function Start-DockerSetup {
    Write-Section "Setting up Docker environment..."
    
    if (-not $global:DockerAvailable -or -not $global:DockerComposeAvailable) {
        Write-Error "Docker or Docker Compose not available"
        return $false
    }
    
    try {
        Write-Status "Building Docker images..."
        docker-compose build
        
        Write-Status "Starting services..."
        docker-compose up -d
        
        Write-Status "Waiting for services to be ready..."
        Start-Sleep -Seconds 30
        
        # Check if services are running
        $services = docker-compose ps
        if ($services -match "Up") {
            Write-Status "Docker services are running successfully"
            return $true
        } else {
            Write-Error "Some Docker services failed to start"
            return $false
        }
    } catch {
        Write-Error "Docker setup failed: $_"
        return $false
    }
}

function Start-ManualSetup {
    Write-Section "Setting up manual environment..."
    
    if (-not $global:PythonAvailable) {
        Write-Error "Python is required for manual setup"
        Write-Host "Please install Python 3.11+ from https://python.org"
        exit 1
    }
    
    New-Directories
    Install-PythonDeps
    Initialize-Database
    Copy-Models
    New-Config
    
    Write-Status "Manual setup completed successfully"
}

function Start-Platform {
    Write-Section "Starting NetGuard AI platform..."
    
    # Check if Docker is already running
    if ($global:DockerAvailable -and $global:DockerComposeAvailable) {
        try {
            $services = docker-compose ps 2>$null
            if ($services -match "Up") {
                Write-Status "Platform is already running via Docker"
                return $true
            }
        } catch {
            # Docker not running, continue with manual start
        }
    }
    
    # Start manually
    Write-Status "Starting NetGuard AI API server..."
    
    # Activate virtual environment
    & ".\venv\Scripts\Activate.ps1"
    
    # Start the server in background
    $job = Start-Job -ScriptBlock {
        Set-Location $using:PWD
        & ".\venv\Scripts\Activate.ps1"
        uvicorn api.main:app --host 0.0.0.0 --port 8000
    }
    
    Write-Status "API server started with Job ID: $($job.Id)"
    
    # Wait for server to start
    Start-Sleep -Seconds 10
    
    # Check if server is responding
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8000/api/v1/health" -TimeoutSec 5
        if ($response.StatusCode -eq 200) {
            Write-Status "API server is responding successfully"
            return $true
        }
    } catch {
        Write-Error "API server failed to start properly"
        return $false
    }
}

function Show-Info {
    Write-Section "Setup Complete! 🎉"
    Write-Host ""
    Write-Host "NetGuard AI is now running and ready to protect your network!" -ForegroundColor $colors.Green
    Write-Host ""
    Write-Host "🌐 Access Points:" -ForegroundColor $colors.Blue
    Write-Host "   • Main Dashboard: http://localhost:8000/dashboard"
    Write-Host "   • API Documentation: http://localhost:8000/docs"
    Write-Host "   • Health Check: http://localhost:8000/api/v1/health"
    Write-Host ""
    Write-Host "📊 Monitoring:" -ForegroundColor $colors.Blue
    Write-Host "   • Logs: Get-Content logs\api.log -Wait"
    Write-Host "   • Status: Invoke-WebRequest http://localhost:8000/api/v1/health"
    Write-Host ""
    Write-Host "🛠️  Next Steps:" -ForegroundColor $colors.Blue
    Write-Host "   1. Configure threat intelligence API keys in .env"
    Write-Host "   2. Customize response rules via the API"
    Write-Host "   3. Set up your network interface for monitoring"
    Write-Host "   4. Review the dashboard for real-time insights"
    Write-Host ""
    Write-Host "📚 Documentation: See README.md for detailed usage instructions"
    Write-Host ""
    Write-Status "Happy threat hunting! 🛡️"
}

function Main {
    Write-Host "🛡️  NetGuard AI - Intelligent Network Security Platform" -ForegroundColor $colors.Blue
    Write-Host "==========================================================`n"
    
    if ($Help) {
        Show-Help
        return
    }
    
    Write-Status "Starting NetGuard AI setup for Windows..."
    
    Test-Requirements
    
    $setupMethod = ""
    
    if ($Docker) {
        $setupMethod = "docker"
    } elseif ($Manual) {
        $setupMethod = "manual"
    } else {
        # Interactive selection
        Write-Host "`nSetup Options:" -ForegroundColor $colors.Blue
        if ($global:DockerAvailable -and $global:DockerComposeAvailable) {
            Write-Host "1. Docker Setup (Recommended) - Complete containerized environment"
        }
        if ($global:PythonAvailable) {
            Write-Host "2. Manual Setup - Direct installation on your system"
        }
        Write-Host "3. Help - Show detailed information"
        Write-Host ""
        
        do {
            $choice = Read-Host "Select setup method (1-3)"
            switch ($choice) {
                "1" {
                    if ($global:DockerAvailable -and $global:DockerComposeAvailable) {
                        $setupMethod = "docker"
                    } else {
                        Write-Warning "Docker is not available. Please choose another option."
                    }
                }
                "2" {
                    if ($global:PythonAvailable) {
                        $setupMethod = "manual"
                    } else {
                        Write-Warning "Python is not available. Please install Python first."
                    }
                }
                "3" {
                    Show-Help
                    return
                }
                default {
                    Write-Warning "Invalid choice. Please select 1, 2, or 3."
                }
            }
        } while ($setupMethod -eq "")
    }
    
    # Execute setup
    $success = $false
    
    switch ($setupMethod) {
        "docker" {
            $success = Start-DockerSetup
        }
        "manual" {
            Start-ManualSetup
            $success = Start-Platform
        }
    }
    
    if ($success) {
        Show-Info
    } else {
        Write-Error "Setup failed. Please check the error messages above and try again."
        exit 1
    }
}

# Execute main function
Main