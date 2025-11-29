Quickstart — start server and run endpoint tests (PowerShell)

1) Start server in background (detached) and write logs:

```powershell
Set-Location "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
if (-not (Test-Path logs)) { New-Item -ItemType Directory -Path logs }
Start-Process -FilePath python -ArgumentList '-m','uvicorn','api.main:app','--host','127.0.0.1','--port','8080' -RedirectStandardOutput logs\server.log -RedirectStandardError logs\server.err -WindowStyle Normal
```

2) Run quick endpoint tests:

```powershell
Set-Location "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
python -u test_endpoints.py
```

3) Tail the server log:

```powershell
Get-Content logs\server.log -Tail 200 -Wait
```

Notes:
- Ensure you run these commands from the `netguard-ai` folder so imports resolve correctly.
- Use the `Stop-Process` command to stop the server if needed:

```powershell
Get-Process -Name python -ErrorAction SilentlyContinue | Where-Object {$_.Path -like '*netguard-ai*'} | Stop-Process -Force
```
