# NetGuard AI - Windows Quick Start Guide

Welcome to NetGuard AI! This guide will help you get started on Windows systems.

## Prerequisites

### Required Software
- **Windows 10/11** or **Windows Server 2019+**
- **PowerShell 5.1+** (included with Windows)
- **Administrator privileges** (recommended for full network capture capabilities)

### For Manual Setup
- **Python 3.11+** - Download from [python.org](https://www.python.org/downloads/)
- **Npcap** - Download from [nmap.org/npcap](https://nmap.org/npcap/) (for packet capture)

### For Docker Setup (Recommended)
- **Docker Desktop** - Download from [docker.com](https://www.docker.com/products/docker-desktop)
- **Docker Compose** (included with Docker Desktop)

## Quick Installation

### Option 1: One-Command Setup (Docker - Recommended)
Open **PowerShell as Administrator** and run:
```powershell
cd "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
.\setup.ps1 -Docker
```

### Option 2: Manual Setup
```powershell
cd "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
.\setup.ps1 -Manual
```

### Option 3: Interactive Setup
```powershell
cd "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
.\setup.ps1
```

## Alternative Docker Setup

If you prefer using Docker commands directly:

```powershell
# Build and start services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f api
```

## Accessing NetGuard AI

Once setup is complete, access the platform at:

- **Main Dashboard**: http://localhost:8000/dashboard
- **API Documentation**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/api/v1/health

## Windows-Specific Configuration

### Network Interfaces
NetGuard AI will automatically detect your network interfaces. To specify a particular interface:

1. List available interfaces:
   ```powershell
   python -c "from scapy.all import show_interfaces; show_interfaces()"
   ```

2. Update `.env` file:
   ```
   NETWORK_INTERFACE=Ethernet
   ```

### Windows Firewall
If you encounter connection issues, you may need to allow the application through Windows Firewall:

1. Open **Windows Defender Firewall**
2. Click **Allow an app or feature through Windows Defender Firewall**
3. Add **Python** or **Docker** if not already present

### Running as Service (Optional)

To run NetGuard AI as a Windows service, you can use `nssm` (Non-Sucking Service Manager):

1. Download NSSM from [nssm.cc](https://nssm.cc/download)
2. Install the service:
   ```powershell
   nssm install NetGuardAI "C:\path\to\python.exe" "C:\path\to\netguard-ai\api\main.py"
   nssm start NetGuardAI
   ```

## Troubleshooting

### Common Issues

**1. "Execution policy does not allow running scripts"**
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

**2. "Python not found"**
- Ensure Python is installed and added to PATH
- Restart PowerShell after Python installation

**3. "Docker not found"**
- Install Docker Desktop for Windows
- Ensure Docker is running (check system tray)

**4. "Permission denied for network capture"**
- Run PowerShell as Administrator
- Install Npcap with "Install Npcap in WinPcap API-compatible mode" checked

**5. "Port 8000 already in use"**
```powershell
# Find what's using the port
netstat -ano | findstr :8000

# Kill the process (replace PID with actual process ID)
taskkill /PID <PID> /F
```

### Checking System Status

**View running services:**
```powershell
# For Docker setup
docker-compose ps

# For manual setup
Get-Process python | Where-Object {$_.ProcessName -eq "python"}
```

**View logs:**
```powershell
# API logs
Get-Content logs\api.log -Wait

# Docker logs
docker-compose logs -f api
```

**Test API connectivity:**
```powershell
Invoke-WebRequest -Uri "http://localhost:8000/api/v1/health"
```

## Configuration

### Environment Variables
Edit the `.env` file to customize settings:

```
# Database
DATABASE_URL=sqlite:///data/netguard.db

# Network
NETWORK_INTERFACE=auto

# Features
ENABLE_AUTO_RESPONSE=true
ENABLE_THREAT_INTEL=true

# API Keys (optional)
OTX_API_KEY=your-key-here
```

### Threat Intelligence APIs
To enable enhanced threat detection, add API keys to `.env`:

- **AlienVault OTX**: [otx.alienvault.com](https://otx.alienvault.com/)
- **VirusTotal**: [virustotal.com](https://www.virustotal.com/gui/join-us)
- **Shodan**: [shodan.io](https://www.shodan.io/)

## Performance Optimization

### For Windows Systems:
1. **Disable Windows Defender real-time scanning** for the NetGuard AI directory (if safe to do so)
2. **Increase virtual memory** if processing large amounts of network data
3. **Use SSD storage** for better database performance
4. **Configure Windows power settings** to "High Performance" mode

### Resource Monitoring:
```powershell
# Monitor CPU and memory usage
Get-Process python | Select-Object ProcessName, CPU, WorkingSet

# Monitor disk usage
Get-WmiObject -Class Win32_LogicalDisk | Select-Object DeviceID, FreeSpace, Size
```

## Security Considerations

1. **Run with appropriate privileges** - Administrator for packet capture
2. **Configure Windows Firewall** appropriately
3. **Regularly update** threat intelligence feeds
4. **Monitor logs** for suspicious activities
5. **Use HTTPS** in production environments

## Getting Help

- **Documentation**: Check the main `README.md` file
- **API Reference**: Visit http://localhost:8000/docs when running
- **Logs**: Check `logs/api.log` for detailed error messages
- **System Requirements**: Run `.\setup.ps1 -Help` for detailed requirements

## Next Steps

1. **Configure your network interface** for monitoring
2. **Set up threat intelligence API keys** for enhanced detection
3. **Customize response rules** via the API
4. **Explore the dashboard** for real-time insights
5. **Review logs** to understand network traffic patterns

Happy threat hunting! 🛡️