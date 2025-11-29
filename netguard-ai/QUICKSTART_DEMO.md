# NetGuard AI - Quick Start Demo Guide
## 🎯 Detection → Classification → Trigger → Action → Log

---

## ⚡ QUICK DEMO (5 Minutes)

### 1. Start Server (Elevated PowerShell)
```powershell
cd "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
python start.py
```

**Wait for**: "✅ Packet monitoring started!"

---

### 2. Open Dashboard
- URL: **http://localhost:8000/dashboard**
- Keep visible on screen

---

### 3. Trigger Attack (New PowerShell)
```powershell
cd "d:\sem5\ML LAB\real-time-network-anomaly-detection\netguard-ai"
python tools/simulate_attack.py port_scan
```

---

### 4. Watch Terminal for Workflow

**DETECTION** ⚡
```
🚨 ANOMALY DETECTED | Source: 127.0.0.1 | Score: 0.XXX
```

**CLASSIFICATION** 🔍
```
🔍 CLASSIFICATION | Evaluating anomaly
⚠️ HIGH THREAT | IP: 127.0.0.1 | Score: 0.XXX
```

**TRIGGER + ACTION** 🎯
```
📝 RESPONSE CREATED | Action: RATE_LIMIT
✅ ACTION EXECUTED | RATE_LIMIT applied to 127.0.0.1
```

**LOG** 📊
```
📊 RESPONSE LOGGED | Total responses: 1
```

---

## 🎬 Attack Types

| Command | Threat Level | Response Action |
|---------|-------------|----------------|
| `python tools/simulate_attack.py port_scan` | HIGH | RATE_LIMIT |
| `python tools/simulate_attack.py dos` | CRITICAL | BLOCK_IP |
| `python tools/simulate_attack.py random_traffic` | MEDIUM | ALERT_ONLY |

---

## 📊 Check Response History

**Browser Console** (F12):
```javascript
fetch('http://localhost:8000/api/v1/responses/recent')
  .then(r => r.json())
  .then(d => console.table(d.responses))
```

---

## 🔑 Key Talking Points

1. **Real-time**: Detection and response in milliseconds
2. **AI-Powered**: IsolationForest ML model (42+ features)
3. **Automated**: Zero human intervention
4. **Risk-Based**: Different responses for different threat levels
5. **Auditable**: Complete log trail for compliance

---

## 🐛 Troubleshooting

**No anomalies detected?**
- Run attack longer (wait 15-20 seconds)
- Try different attack type

**Server won't start?**
- Must run as Administrator (packet capture needs admin rights)
- Check Npcap installed

**Dashboard not updating?**
- Refresh browser page
- Check WebSocket status in browser console

---

## 📝 Presentation Script

**Intro** (30 sec):
"NetGuard AI uses machine learning to detect and automatically respond to network threats in real-time."

**Demo** (3 min):
1. "Right now it's monitoring normal traffic" [show dashboard]
2. "I'll simulate a port scan attack" [run command]
3. "Watch the AI detect it..." [point to terminal]
4. "...classify the threat..." [point to HIGH THREAT log]
5. "...and automatically respond!" [point to ACTION EXECUTED]

**Wrap-up** (30 sec):
"All in milliseconds, no human needed. Perfect for SOC automation."

---

## 🎯 Files Modified

1. `api/packet_analyzer/analyzer.py` - Detection + Trigger
2. `api/response_engine/auto_response.py` - Classification + Action + Log
3. `api/main.py` - Component wiring + API
4. `tools/simulate_attack.py` - Attack simulator (NEW)

---

**📄 Full Documentation**: See `DEMO_WORKFLOW.md`

**🚀 You're ready for the demo!**
