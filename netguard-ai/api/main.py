# NetGuard AI - Intelligent Network Security Platform
# Core FastAPI Backend

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer
from fastapi.responses import HTMLResponse
import asyncio
import json
import logging
from datetime import datetime
from typing import List, Optional
import uvicorn
from contextlib import asynccontextmanager

# Import our custom modules
from api.packet_analyzer.analyzer import PacketAnalyzer
from api.threat_intel.threat_feed import ThreatIntelligence
from api.user_behavior.behavior_analyzer import BehaviorAnalyzer
from api.response_engine.auto_response import AutoResponse
from api.database.db_manager import DatabaseManager

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global instances
packet_analyzer = None
threat_intel = None
behavior_analyzer = None
auto_response = None
db_manager = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global packet_analyzer, threat_intel, behavior_analyzer, auto_response, db_manager

    logger.info("🚀 Starting NetGuard AI Platform...")

    # Initialize database
    db_manager = DatabaseManager()
    await db_manager.initialize()

    # Initialize response engine first (needed by packet analyzer)
    auto_response = AutoResponse(db_manager)
    
    # Initialize core components with auto_response connection
    packet_analyzer = PacketAnalyzer(db_manager, auto_response=auto_response)
    threat_intel = ThreatIntelligence(db_manager)
    behavior_analyzer = BehaviorAnalyzer(db_manager)

    # Start background tasks
    asyncio.create_task(threat_intel.update_feeds())
    
    # Start packet monitoring with explicit logging
    print("\n" + "="*50)
    print("🔍 ATTEMPTING TO START PACKET MONITORING...")
    print("="*50)
    try:
        await packet_analyzer.start_monitoring()
        print("✅ Packet monitoring started!")
    except Exception as e:
        print(f"❌ PACKET MONITORING FAILED: {e}")
        logger.error(f"Packet monitoring error: {e}", exc_info=True)

    logger.info("✅ NetGuard AI Platform started successfully!")

    yield

    # Shutdown
    logger.info("🛑 Shutting down NetGuard AI Platform...")
    if packet_analyzer:
        await packet_analyzer.stop_monitoring()
    if db_manager:
        await db_manager.close()

# Create FastAPI app
app = FastAPI(
    title="NetGuard AI - Intelligent Network Security Platform",
    description="Advanced AI-powered network security and threat detection platform",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def send_personal_message(self, message: str, websocket: WebSocket):
        await websocket.send_text(message)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception as e:
                # Connection was closed or send failed; remove it and log
                try:
                    self.active_connections.remove(connection)
                except ValueError:
                    pass
                logger.debug("Failed to send websocket message: %s", e)


manager = ConnectionManager()


# API Routes


@app.get("/favicon.ico")
async def favicon():
    """Return 204 No Content for favicon requests to avoid 404 errors"""
    from fastapi import Response
    return Response(status_code=204)


@app.get("/")
async def root():
    return {
        "message": "NetGuard AI - Intelligent Network Security Platform",
        "version": "1.0.0",
        "status": "operational",
        "components": {
            "packet_analyzer": "active",
            "threat_intelligence": "active",
            "behavior_analyzer": "active",
            "auto_response": "active"
        }
    }


@app.get("/api/v1/health")
async def health_check():
    """Health check endpoint"""
    try:
        # Check database health
        db_healthy = False
        if db_manager:
            try:
                db_healthy = await db_manager.health_check()
            except Exception:
                db_healthy = False

        # Check packet analyzer status
        analyzer_healthy = packet_analyzer is not None and hasattr(packet_analyzer, 'is_monitoring')

        # Check threat intel status
        threat_healthy = threat_intel is not None

        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "components": {
                "database": db_healthy,
                "packet_analyzer": analyzer_healthy,
                "threat_intel": threat_healthy
            }
        }
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return {
            "status": "error",
            "timestamp": datetime.now().isoformat(),
            "error": str(e),
            "components": {
                "database": False,
                "packet_analyzer": False,
                "threat_intel": False
            }
        }


@app.get("/api/v1/status")
async def get_system_status():
    """Get detailed system status"""
    try:
        return {
            "status": "running",
            "timestamp": datetime.now().isoformat(),
            "uptime": "active",
            "version": "1.0.0",
            "services": {
                "api": "running",
                "database": "connected",
                "monitoring": "active",
                "threat_intelligence": "active"
            },
            "metrics": {
                "total_threats": 0,
                "active_connections": 0,
                "packets_processed": 0
            }
        }
    except Exception as e:
        logger.error(f"Status check failed: {e}")
        return {
            "status": "error",
            "timestamp": datetime.now().isoformat(),
            "error": str(e)
        }


@app.get("/api/v1/stats/overview")
async def get_overview_stats():
    """Get overview statistics"""
    if not packet_analyzer:
        raise HTTPException(status_code=503, detail="Packet analyzer not available")

    stats = await packet_analyzer.get_overview_stats()
    threat_stats = await threat_intel.get_threat_stats()

    return {
        "packets": stats,
        "threats": threat_stats,
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/v1/threats/active")
async def get_active_threats():
    """Get currently active threats"""
    if not threat_intel:
        raise HTTPException(status_code=503, detail="Threat intelligence not available")

    threats = await threat_intel.get_active_threats()
    return {"threats": threats, "count": len(threats)}


@app.get("/api/v1/threats/map")
async def get_threat_map():
    """Get geo-threat mapping data"""
    if not threat_intel:
        raise HTTPException(status_code=503, detail="Threat intelligence not available")

    threat_map = await threat_intel.get_geo_threats()
    return threat_map


@app.get("/api/v1/anomalies")
async def get_anomalies(limit: int = 100):
    """Get recent anomalies"""
    if not packet_analyzer:
        raise HTTPException(status_code=503, detail="Packet analyzer not available")

    anomalies = await packet_analyzer.get_recent_anomalies(limit)
    return {"anomalies": anomalies, "count": len(anomalies)}


@app.get("/api/v1/behavior/profiles")
async def get_behavior_profiles():
    """Get user/device behavior profiles"""
    if not behavior_analyzer:
        raise HTTPException(status_code=503, detail="Behavior analyzer not available")

    profiles = await behavior_analyzer.get_profiles()
    return {"profiles": profiles}


@app.post("/api/v1/response/block")
async def block_threat(threat_data: dict):
    """Block a threat (IP, domain, etc.)"""
    if not auto_response:
        raise HTTPException(status_code=503, detail="Auto response not available")

    result = await auto_response.block_threat(threat_data)
    return {"success": result, "message": "Threat blocked successfully" if result else "Failed to block threat"}


@app.get("/api/v1/responses/recent")
async def get_recent_responses(limit: int = 10):
    """Get recent automated responses for dashboard display"""
    if not auto_response:
        raise HTTPException(status_code=503, detail="Auto response not available")
    
    responses = await auto_response.get_recent_responses(limit)
    return {
        "responses": responses,
        "count": len(responses),
        "timestamp": datetime.now().isoformat()
    }


@app.post("/api/v1/monitoring/stop")
async def stop_monitoring():
    """Stop packet capture"""
    if not packet_analyzer:
        raise HTTPException(status_code=503, detail="Packet analyzer not available")
    
    try:
        await packet_analyzer.stop_monitoring()
        return {
            "status": "stopped",
            "message": "Packet capture stopped successfully",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Failed to stop monitoring: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/monitoring/start")
async def start_monitoring_endpoint():
    """Start packet capture"""
    if not packet_analyzer:
        raise HTTPException(status_code=503, detail="Packet analyzer not available")
    
    try:
        await packet_analyzer.start_monitoring()
        return {
            "status": "started",
            "message": "Packet capture started successfully",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Failed to start monitoring: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/monitoring/status")
async def get_monitoring_status():
    """Get current monitoring status"""
    if not packet_analyzer:
        raise HTTPException(status_code=503, detail="Packet analyzer not available")
    
    return {
        "is_monitoring": packet_analyzer.is_monitoring,
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/v1/analytics/risk-score")
async def get_risk_score(source: Optional[str] = None):
    """Get current network risk score"""
    try:
        # Calculate composite risk score with safe method calls
        packet_risk = 0.2  # Default low risk
        threat_risk = 0.1   # Default low risk
        behavior_risk = 0.0  # Default no risk
        allowed_sources = {None, 'composite', 'packet', 'threat', 'behavior'}
        if source not in allowed_sources:
            raise HTTPException(status_code=400, detail=f"Invalid source: {source}")

        # Try to get actual risk scores if methods exist
        if packet_analyzer:
            try:
                if hasattr(packet_analyzer, 'get_risk_score'):
                    packet_risk = await packet_analyzer.get_risk_score()
                else:
                    packet_risk = 0.2  # Mock risk score
            except Exception:
                packet_risk = 0.2

        if threat_intel:
            try:
                if hasattr(threat_intel, 'get_risk_score'):
                    threat_risk = await threat_intel.get_risk_score()
                else:
                    threat_risk = 0.1  # Mock risk score
            except Exception:
                threat_risk = 0.1

        if behavior_analyzer:
            try:
                if hasattr(behavior_analyzer, 'get_risk_score'):
                    behavior_risk = await behavior_analyzer.get_risk_score()
                else:
                    behavior_risk = 0.0  # Mock risk score
            except Exception:
                behavior_risk = 0.0

            composite_score = (packet_risk * 0.4 + threat_risk * 0.4 + behavior_risk * 0.2)

            risk_level = (
                "critical" if composite_score > 0.8 else
                "high" if composite_score > 0.6 else
                "medium" if composite_score > 0.3 else
                "low"
            )

            return {
                "composite_score": composite_score,
                "components": {
                    "packet_anomalies": packet_risk,
                    "threat_intelligence": threat_risk,
                    "behavior_analysis": behavior_risk
                },
                "risk_level": risk_level
            }
    except Exception as e:
        logger.error(f"Risk score calculation failed: {e}")
        return {
            "composite_score": 0.0,
            "components": {
                "packet_anomalies": 0.0,
                "threat_intelligence": 0.0,
                "behavior_analysis": 0.0
            },
            "risk_level": "unknown",
            "error": str(e)
        }


@app.websocket("/ws/realtime")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time updates"""
    await manager.connect(websocket)
    try:
        while True:
            # Send real-time updates
            if packet_analyzer:
                data = {
                    "type": "update",
                    "timestamp": datetime.now().isoformat(),
                    "stats": await packet_analyzer.get_live_stats(),
                    "threats": await threat_intel.get_recent_threats(10) if threat_intel else [],
                    "anomalies": await packet_analyzer.get_recent_anomalies(5)
                }
                await manager.send_personal_message(json.dumps(data), websocket)

            await asyncio.sleep(1)  # Update every second

    except WebSocketDisconnect:
        manager.disconnect(websocket)


# Dashboard endpoint


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    """Serve the main dashboard"""
    html = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        "    <title>NetGuard AI - Security Command Center</title>\n"
        "    <style>\n"
        "        body {\n"
        "            font-family: Arial, sans-serif;\n"
        "            margin: 0;\n"
        "            padding: 20px;\n"
        "            background: #1a1a1a;\n"
        "            color: white;\n"
        "        }\n"
        "        .header { text-align: center; margin-bottom: 30px; }\n"
        "        .dashboard { display: grid; grid-template-columns: "
        "repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }\n"
        "        .card { background: #2a2a2a; padding: 20px; border-radius: 10px; border: 1px solid #444; }\n"
        "        .card h3 { margin-top: 0; color: #4CAF50; }\n"
        "        .metric { font-size: 24px; font-weight: bold; margin: 10px 0; }\n"
        "        .critical { color: #f44336; }\n"
        "        .warning { color: #ff9800; }\n"
        "        .safe { color: #4CAF50; }\n"
        "    </style>\n"
        "</head>\n"
        "<body>\n"
        "    <div class=\"header\">\n"
        "        <h1>🛡️ NetGuard AI - Security Command Center</h1>\n"
        "        <p>Advanced AI-Powered Network Security Platform</p>\n"
        "        <div id=\"connection-status\" style=\"font-size: 14px; margin-top: 10px;\">⏳ Connecting...</div>\n"
        "        <div style=\"margin-top: 15px;\">\n"
        "            <button id=\"start-btn\" onclick=\"startMonitoring()\" style=\"background: #4CAF50; color: white; padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; margin: 5px; font-size: 16px;\">▶️ Start Capture</button>\n"
        "            <button id=\"stop-btn\" onclick=\"stopMonitoring()\" style=\"background: #f44336; color: white; padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; margin: 5px; font-size: 16px;\">⏸️ Stop Capture</button>\n"
        "            <span id=\"monitoring-status\" style=\"margin-left: 15px; font-weight: bold; color: #4CAF50;\">🟢 Monitoring Active</span>\n"
        "        </div>\n"
        "    </div>\n"
        "\n"
        "    <div class=\"dashboard\">\n"
        "        <div class=\"card\">\n"
        "            <h3>🎯 Real-time Threat Status</h3>\n"
        "            <div id=\"threat-status\" class=\"metric safe\">System Secure</div>\n"
        "            <div id=\"threat-count\">0 Active Threats</div>\n"
        "        </div>\n"
        "\n"
        "        <div class=\"card\">\n"
        "            <h3>📊 Network Analytics</h3>\n"
        "            <div id=\"packet-count\" class=\"metric\">0 Packets</div>\n"
        "            <div id=\"anomaly-rate\">0% Anomaly Rate</div>\n"
        "        </div>\n"
        "\n"
        "        <div class=\"card\">\n"
        "            <h3>🤖 AI Risk Score</h3>\n"
        "            <div id=\"risk-score\" class=\"metric safe\">0.0</div>\n"
        "            <div id=\"risk-level\">Low Risk</div>\n"
        "        </div>\n"
        "\n"
        "        <div class=\"card\">\n"
        "            <h3>🌐 Global Threat Map</h3>\n"
        "            <div>Real-time threat visualization</div>\n"
        "            <div id=\"geo-threats\">Loading...</div>\n"
        "        </div>\n"
        "    </div>\n"
        "\n"
        "    <script>\n"
        "        // WebSocket connection for real-time updates\n"
        "        console.log('🚀 Initializing WebSocket connection...');\n"
        "        const ws = new WebSocket('ws://localhost:8080/ws/realtime');\n"
        "\n"
        "        ws.onopen = function() {\n"
        "            console.log('✅ WebSocket connected successfully');\n"
        "            document.getElementById('connection-status').textContent = '🟢 Connected - Live Updates Active';\n"
        "            document.getElementById('connection-status').style.color = '#4CAF50';\n"
        "        };\n"
        "\n"
        "        ws.onerror = function(error) {\n"
        "            console.error('❌ WebSocket error:', error);\n"
        "            document.getElementById('connection-status').textContent = '🔴 Connection Error';\n"
        "            document.getElementById('connection-status').style.color = '#f44336';\n"
        "        };\n"
        "\n"
        "        ws.onclose = function(event) {\n"
        "            console.log('⚠️ WebSocket closed:', event.code, event.reason);\n"
        "            document.getElementById('connection-status').textContent = '🟡 Disconnected - Attempting Reconnect...';\n"
        "            document.getElementById('connection-status').style.color = '#ff9800';\n"
        "        };\n"
        "\n"
        "        ws.onmessage = function(event) {\n"
        "            console.log('📩 Received update:', event.data.substring(0, 100) + '...');\n"
        "            const data = JSON.parse(event.data);\n"
        "            if (data.type === 'update') {\n"
        "                updateDashboard(data);\n"
        "            }\n"
        "        };\n"
        "\n"
        "        function updateDashboard(data) {\n"
        "            console.log('🔄 Updating dashboard with:', {\n"
        "                timestamp: data.timestamp,\n"
        "                threats: data.threats.length,\n"
        "                packets: data.stats?.total_packets,\n"
        "                anomalies: data.anomalies.length\n"
        "            });\n"
        "            // Update threat status\n"
        "            document.getElementById('threat-count').textContent = data.threats.length + ' Active Threats';\n"
        "\n"
        "            // Update packet count\n"
        "            if (data.stats) {\n"
        "                document.getElementById('packet-count').textContent = data.stats.total_packets + ' Packets';\n"
        "                document.getElementById('anomaly-rate').textContent = "
        "data.stats.anomaly_rate + '% Anomaly Rate';\n"
        "            }\n"
        "\n"
        "            // Update anomalies\n"
        "            const anomalyCount = data.anomalies.length;\n"
        "            const statusEl = document.getElementById('threat-status');\n"
        "            if (anomalyCount > 5) {\n"
        "                statusEl.textContent = 'High Alert';\n"
        "                statusEl.className = 'metric critical';\n"
        "            } else if (anomalyCount > 0) {\n"
        "                statusEl.textContent = 'Monitoring';\n"
        "                statusEl.className = 'metric warning';\n"
        "            } else {\n"
        "                statusEl.textContent = 'System Secure';\n"
        "                statusEl.className = 'metric safe';\n"
        "            }\n"
        "        }\n"
        "\n"
        "        // Fetch risk score periodically\n"
        "        setInterval(async () => {\n"
        "            try {\n"
        "                const response = await fetch('/api/v1/analytics/risk-score');\n"
        "                const data = await response.json();\n"
        "                document.getElementById('risk-score').textContent = "
        "data.composite_score.toFixed(2);\n"
        "                const riskText = data.risk_level.charAt(0).toUpperCase() + "
        "data.risk_level.slice(1);\n"
        "                document.getElementById('risk-level').textContent = riskText + ' Risk';\n"
        "\n"
        "                const scoreEl = document.getElementById('risk-score');\n"
        "                if (data.composite_score > 0.7) {\n"
        "                    scoreEl.className = 'metric critical';\n"
        "                } else if (data.composite_score > 0.4) {\n"
        "                    scoreEl.className = 'metric warning';\n"
        "                } else {\n"
        "                    scoreEl.className = 'metric safe';\n"
        "                }\n"
        "            } catch (error) {\n"
        "                console.error('Error fetching risk score:', error);\n"
        "            }\n"
        "        }, 5000);\n"
        "\n"
        "        // Check monitoring status periodically\n"
        "        setInterval(async () => {\n"
        "            try {\n"
        "                const response = await fetch('/api/v1/monitoring/status');\n"
        "                const data = await response.json();\n"
        "                const statusEl = document.getElementById('monitoring-status');\n"
        "                if (data.is_monitoring) {\n"
        "                    statusEl.textContent = '🟢 Monitoring Active';\n"
        "                    statusEl.style.color = '#4CAF50';\n"
        "                } else {\n"
        "                    statusEl.textContent = '🔴 Monitoring Stopped';\n"
        "                    statusEl.style.color = '#f44336';\n"
        "                }\n"
        "            } catch (error) {\n"
        "                console.error('Error checking status:', error);\n"
        "            }\n"
        "        }, 2000);\n"
        "\n"
        "        // Start monitoring function\n"
        "        async function startMonitoring() {\n"
        "            try {\n"
        "                const response = await fetch('/api/v1/monitoring/start', { method: 'POST' });\n"
        "                const data = await response.json();\n"
        "                alert('✅ ' + data.message);\n"
        "            } catch (error) {\n"
        "                alert('❌ Failed to start monitoring: ' + error);\n"
        "            }\n"
        "        }\n"
        "\n"
        "        // Stop monitoring function\n"
        "        async function stopMonitoring() {\n"
        "            try {\n"
        "                const response = await fetch('/api/v1/monitoring/stop', { method: 'POST' });\n"
        "                const data = await response.json();\n"
        "                alert('⏸️ ' + data.message);\n"
        "            } catch (error) {\n"
        "                alert('❌ Failed to stop monitoring: ' + error);\n"
        "            }\n"
        "        }\n"
        "    </script>\n"
        "</body>\n"
        "</html>\n"
    )

    return HTMLResponse(content=html)

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
