# Enhanced Packet Analyzer - Building on your existing ML model
# NetGuard AI - Packet Analysis Engine

import asyncio
import logging
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
import numpy as np
import pandas as pd
import joblib
from scapy.all import IP, TCP, UDP, ICMP, AsyncSniffer
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class PacketInfo:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    size: int
    port_src: Optional[int]
    port_dst: Optional[int]
    anomaly_score: float
    is_anomaly: bool
    features: Dict
    geo_location: Optional[Dict] = None
    threat_indicators: Optional[List[str]] = None

class PacketAnalyzer:
    def __init__(self, db_manager, auto_response=None):
        self.db_manager = db_manager
        self.auto_response = auto_response  # Reference to auto-response engine
        self.event_loop = None  # Will store the main event loop

        # Load existing ML models
        try:
            self.anomaly_model = joblib.load('../models/anomaly_model.joblib')
            self.scaler = joblib.load('../processed/preprocessor.joblib')
            logger.info("✅ ML models loaded successfully")
        except Exception as e:
            logger.error(f"❌ Error loading ML models: {e}")
            self.anomaly_model = None
            self.scaler = None

        # Enhanced statistics tracking
        self.packet_count = 0
        self.anomaly_threshold = 0.3  # Lowered to 0.3 for easier demo triggering (was 0.5)
        self.is_monitoring = False
        self.sniffer = None

        # Advanced tracking
        self.packet_buffer = deque(maxlen=10000)
        self.anomaly_buffer = deque(maxlen=1000)
        self.connection_tracker = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'first_seen': None, 'last_seen': None,
            'anomaly_count': 0, 'risk_score': 0.0
        })

        # Protocol and pattern analysis
        self.protocol_stats = defaultdict(int)
        self.port_stats = defaultdict(int)
        self.ip_reputation = defaultdict(lambda: {'score': 0.5, 'events': []})

        # Behavioral baselines
        self.traffic_baselines = {
            'hourly_patterns': defaultdict(list),
            'protocol_ratios': defaultdict(float),
            'size_distributions': defaultdict(list)
        }

        # Advanced threat correlation
        self.threat_correlations = deque(maxlen=100)
        
        # Store event loop for thread-safe async calls
        self.event_loop = None

    async def initialize(self):
        """Initialize the packet analyzer"""
        logger.info("🔧 Initializing Enhanced Packet Analyzer...")

        # Load historical baselines if available
        await self._load_baselines()

        # Initialize geo-location service
        await self._initialize_geolocation()

        logger.info("✅ Packet Analyzer initialized")

    async def _load_baselines(self):
        """Load historical traffic baselines"""
        try:
            # This would load from your database
            baselines = await self.db_manager.get_traffic_baselines()
            if baselines:
                self.traffic_baselines.update(baselines)
                logger.info("📊 Traffic baselines loaded")
        except Exception as e:
            logger.warning(f"Could not load baselines: {e}")

    async def _initialize_geolocation(self):
        """Initialize IP geolocation service"""
        # Placeholder for GeoIP integration
        logger.info("🌍 Geolocation service ready")

    def extract_enhanced_features(self, packet) -> Dict:
        """Extract enhanced features from packet - building on your existing feature extraction"""

        # Use your existing feature extraction as base
        base_features = self._extract_base_features(packet)

        # Add enhanced features
        enhanced_features = {
            **base_features,

            # Temporal features
            'hour_of_day': datetime.now().hour,
            'day_of_week': datetime.now().weekday(),
            'is_weekend': datetime.now().weekday() >= 5,

            # Connection context
            'connection_duration': self._get_connection_duration(packet),
            'packets_in_connection': self._get_connection_packet_count(packet),
            'bytes_in_connection': self._get_connection_byte_count(packet),

            # Behavioral features
            'src_ip_reputation': self._get_ip_reputation(packet),
            'protocol_deviation': self._get_protocol_deviation(packet),
            'size_deviation': self._get_size_deviation(packet),

            # Threat intelligence features
            'in_threat_feed': self._check_threat_feeds(packet),
            'suspicious_port': self._is_suspicious_port(packet),
            'geo_risk_score': self._get_geo_risk_score(packet),
        }

        return enhanced_features

    def _extract_base_features(self, packet):
        """Your existing feature extraction logic"""
        features = {
            'dur': 0,
            'proto': (
                'tcp' if packet.haslayer('TCP') else
                'udp' if packet.haslayer('UDP') else
                'icmp' if packet.haslayer('ICMP') else
                'other'
            ),
            'service': 'none',
            'state': 'INT',
            'spkts': 1,
            'dpkts': 1,
            'sbytes': len(packet),
            'dbytes': 0,
            'rate': 0,
            'sttl': packet[IP].ttl if packet.haslayer(IP) else 0,
            'dttl': 0,
            'sload': 0,
            'dload': 0,
            'sloss': 0,
            'dloss': 0,
            'sinpkt': 0,
            'dinpkt': 0,
            'sjit': 0,
            'djit': 0,
            'swin': packet[TCP].window if packet.haslayer(TCP) else 0,
            'stcpb': 0,
            'dtcpb': 0,
            'dwin': 0,
            'tcprtt': 0,
            'synack': 0,
            'ackdat': 0,
            'smean': len(packet),
            'dmean': 0,
            'trans_depth': 0,
            'response_body_len': 0,
            'ct_srv_src': 0,
            'ct_state_ttl': 0,
            'ct_dst_ltm': 0,
            'ct_src_dport_ltm': 0,
            'ct_dst_sport_ltm': 0,
            'ct_dst_src_ltm': 0,
            'is_ftp_login': 0,
            'ct_ftp_cmd': 0,
            'ct_flw_http_mthd': 0,
            'ct_src_ltm': 0,
            'ct_srv_dst': 0,
            'is_sm_ips_ports': 0
        }
        return features

    def _get_connection_duration(self, packet) -> float:
        """Get duration of current connection"""
        if not packet.haslayer(IP):
            return 0.0

        conn_key = self._get_connection_key(packet)
        conn_info = self.connection_tracker.get(conn_key, {})

        if conn_info.get('first_seen'):
            return (datetime.now() - conn_info['first_seen']).total_seconds()
        return 0.0

    def _get_connection_packet_count(self, packet) -> int:
        """Get packet count for this connection"""
        conn_key = self._get_connection_key(packet)
        return self.connection_tracker.get(conn_key, {}).get('packets', 0)

    def _get_connection_byte_count(self, packet) -> int:
        """Get byte count for this connection"""
        conn_key = self._get_connection_key(packet)
        return self.connection_tracker.get(conn_key, {}).get('bytes', 0)

    def _get_connection_key(self, packet) -> str:
        """Generate connection key from packet"""
        if not packet.haslayer(IP):
            return "unknown"

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        else:
            src_port = dst_port = 0

        return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"

    def _get_ip_reputation(self, packet) -> float:
        """Get IP reputation score"""
        if not packet.haslayer(IP):
            return 0.5

        src_ip = packet[IP].src
        return self.ip_reputation[src_ip]['score']

    def _get_protocol_deviation(self, packet) -> float:
        """Calculate how much this protocol deviates from baseline"""
        if not packet.haslayer(IP):
            return 0.0

        protocol = 'tcp' if packet.haslayer(TCP) else 'udp' if packet.haslayer(UDP) else 'other'
        total_packets = sum(self.protocol_stats.values()) or 1
        current_ratio = self.protocol_stats[protocol] / total_packets
        baseline_ratio = self.traffic_baselines['protocol_ratios'].get(protocol, 0.33)

        return abs(current_ratio - baseline_ratio)

    def _get_size_deviation(self, packet) -> float:
        """Calculate packet size deviation from baseline"""
        size = len(packet)
        hour = datetime.now().hour
        baseline_sizes = self.traffic_baselines['hourly_patterns'].get(hour, [])

        if not baseline_sizes:
            return 0.0

        baseline_mean = np.mean(baseline_sizes)
        baseline_std = np.std(baseline_sizes) or 1

        return abs(size - baseline_mean) / baseline_std

    def _check_threat_feeds(self, packet) -> float:
        """Check if packet matches threat intelligence feeds"""
        # Placeholder - would integrate with actual threat feeds
        return 0.0

    def _is_suspicious_port(self, packet) -> float:
        """Check if packet uses suspicious ports"""
        suspicious_ports = {1337, 31337, 12345, 54321, 6666, 6667}

        if packet.haslayer(TCP):
            if packet[TCP].sport in suspicious_ports or packet[TCP].dport in suspicious_ports:
                return 1.0
        elif packet.haslayer(UDP):
            if packet[UDP].sport in suspicious_ports or packet[UDP].dport in suspicious_ports:
                return 1.0

        return 0.0

    def _get_geo_risk_score(self, packet) -> float:
        """Get geographical risk score for source IP"""
        # Placeholder for GeoIP risk scoring
        return 0.0

    async def detect_enhanced_anomaly(self, features: Dict) -> Tuple[float, Dict]:
        """Enhanced anomaly detection with multiple models"""

        # Use your existing model as primary detector
        primary_score = self._detect_primary_anomaly(features)

        # Add ensemble methods
        behavioral_score = self._detect_behavioral_anomaly(features)
        statistical_score = self._detect_statistical_anomaly(features)

        # Combine scores with weights
        final_score = (
            primary_score * 0.5 +
            behavioral_score * 0.3 +
            statistical_score * 0.2
        )

        # Generate explanation
        explanation = {
            'primary_model': primary_score,
            'behavioral_analysis': behavioral_score,
            'statistical_analysis': statistical_score,
            'final_score': final_score,
            'confidence': self._calculate_confidence(primary_score, behavioral_score, statistical_score),
            'reasons': self._generate_anomaly_reasons(features, final_score)
        }

        return final_score, explanation

    def _detect_primary_anomaly(self, features: Dict) -> float:
        """Use your existing trained model"""
        if not self.anomaly_model or not self.scaler:
            return 0.0

        try:
            # Prepare features in the same order as training
            feature_order = [
                'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes',
                'dbytes', 'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss',
                'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb',
                'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean', 'dmean',
                'trans_depth', 'response_body_len', 'ct_srv_src', 'ct_state_ttl',
                'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm',
                'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm',
                'ct_srv_dst', 'is_sm_ips_ports',
            ]

            feature_values = [features.get(feat, 0) for feat in feature_order]
            df = pd.DataFrame([feature_values], columns=feature_order)

            scaled_features = self.scaler.transform(df)

            # IsolationForest specific handling
            if hasattr(self.anomaly_model, "score_samples"):
                # IsolationForest returns negative scores for anomalies
                # Lower (more negative) = more anomalous
                anomaly_score = self.anomaly_model.score_samples(scaled_features)[0]
                # Normalize: convert to 0-1 range where higher = more anomalous
                # Typical range is roughly -0.5 to 0.5, clip and normalize
                score = max(0.0, min(1.0, (-anomaly_score + 0.5)))
            elif hasattr(self.anomaly_model, "decision_function"):
                # Alternative: use decision_function
                decision_score = self.anomaly_model.decision_function(scaled_features)[0]
                score = max(0.0, min(1.0, (-decision_score + 0.5)))
            elif hasattr(self.anomaly_model, "predict_proba"):
                score = self.anomaly_model.predict_proba(scaled_features)[0][1]
            else:
                # Fallback: predict returns -1 for anomaly, 1 for normal
                prediction = self.anomaly_model.predict(scaled_features)[0]
                score = 1.0 if prediction == -1 else 0.0

            return float(score)
        except Exception as e:
            logger.error(f"Error in primary anomaly detection: {e}")
            return 0.0

    def _detect_behavioral_anomaly(self, features: Dict) -> float:
        """Detect behavioral anomalies"""
        score = 0.0

        # Time-based anomalies
        hour = features.get('hour_of_day', 12)
        if hour < 6 or hour > 22:  # Unusual hours
            score += 0.2

        # Protocol anomalies
        if features.get('protocol_deviation', 0) > 0.5:
            score += 0.3

        # Size anomalies
        if features.get('size_deviation', 0) > 2.0:  # More than 2 std devs
            score += 0.3

        # Reputation anomalies
        if features.get('src_ip_reputation', 0.5) < 0.3:
            score += 0.2

        return min(score, 1.0)

    def _detect_statistical_anomaly(self, features: Dict) -> float:
        """Statistical anomaly detection"""
        # Placeholder for statistical methods (isolation forest, etc.)
        return 0.0

    def _calculate_confidence(self, primary: float, behavioral: float, statistical: float) -> float:
        """Calculate confidence in anomaly detection"""
        scores = [primary, behavioral, statistical]
        return 1.0 - (np.std(scores) / (np.mean(scores) + 0.001))

    def _generate_anomaly_reasons(self, features: Dict, score: float) -> List[str]:
        """Generate human-readable reasons for anomaly"""
        reasons = []

        if score > self.anomaly_threshold:
            if features.get('suspicious_port', 0) > 0:
                reasons.append("Communication on suspicious port")

            if features.get('protocol_deviation', 0) > 0.3:
                reasons.append("Unusual protocol distribution")

            if features.get('size_deviation', 0) > 2:
                reasons.append("Packet size significantly deviates from normal")

            if features.get('src_ip_reputation', 0.5) < 0.3:
                reasons.append("Source IP has poor reputation")

            if features.get('is_weekend') and features.get('hour_of_day', 12) < 6:
                reasons.append("Unusual activity during off-hours")

        return reasons

    def process_packet_sync(self, packet):
        """Synchronous packet processing for sniffer thread"""
        try:
            self.packet_count += 1

            # Extract enhanced features
            features = self.extract_enhanced_features(packet)

            # Detect anomalies (synchronous version)
            anomaly_score = self._detect_primary_anomaly(features)
            behavioral_score = self._detect_behavioral_anomaly(features)
            statistical_score = self._detect_statistical_anomaly(features)
            
            final_score = (
                anomaly_score * 0.5 +
                behavioral_score * 0.3 +
                statistical_score * 0.2
            )
            
            is_anomaly = final_score > self.anomaly_threshold
            
            explanation = {
                'primary_model': anomaly_score,
                'behavioral_analysis': behavioral_score,
                'statistical_analysis': statistical_score,
                'final_score': final_score,
                'reasons': self._generate_anomaly_reasons(features, final_score)
            }

            # Extract packet info
            packet_info = self._extract_packet_info(packet, features, final_score, is_anomaly, explanation)

            # Update tracking
            self._update_tracking(packet_info, features)

            # Store in buffer
            self.packet_buffer.append(packet_info)

            if is_anomaly:
                self.anomaly_buffer.append(packet_info)
                
                # 🚨 TRIGGER AUTO-RESPONSE for detected anomaly
                logger.warning(
                    "🚨 ANOMALY DETECTED | Source: %s → Dest: %s | Score: %.3f | Protocol: %s",
                    packet_info.src_ip,
                    packet_info.dst_ip,
                    final_score,
                    packet_info.protocol
                )
                
                # Schedule auto-response handling if available
                if self.auto_response and self.event_loop:
                    try:
                        # Create anomaly data for response engine
                        anomaly_data = {
                            'type': 'network_anomaly',
                            'source_ip': packet_info.src_ip,
                            'destination_ip': packet_info.dst_ip,
                            'score': final_score,
                            'protocol': packet_info.protocol,
                            'timestamp': packet_info.timestamp.isoformat(),
                            'reasons': explanation.get('reasons', [])
                        }
                        
                        # Schedule async task for response handling using the captured event loop
                        import asyncio
                        asyncio.run_coroutine_threadsafe(
                            self.auto_response.handle_anomaly(anomaly_data),
                            self.event_loop
                        )
                    except Exception as e:
                        logger.error(f"Error triggering auto-response: {e}")

        except Exception as e:
            logger.debug(f"Packet processing error: {e}")

    async def process_packet(self, packet):
        """Enhanced packet processing (async version)"""
        self.packet_count += 1

        # Extract enhanced features
        features = self.extract_enhanced_features(packet)

        # Detect anomalies
        anomaly_score, explanation = await self.detect_enhanced_anomaly(features)
        is_anomaly = anomaly_score > self.anomaly_threshold

        # Extract packet info
        packet_info = self._extract_packet_info(packet, features, anomaly_score, is_anomaly, explanation)

        # Update tracking
        self._update_tracking(packet_info, features)

        # Store in buffer
        self.packet_buffer.append(packet_info)

        if is_anomaly:
            self.anomaly_buffer.append(packet_info)
            await self._handle_anomaly(packet_info)

        # Update baselines periodically
        if self.packet_count % 1000 == 0:
            await self._update_baselines(features)

        return packet_info

    def _extract_packet_info(self, packet, features, anomaly_score, is_anomaly, explanation) -> PacketInfo:
        """Extract structured packet information"""
        src_ip = dst_ip = "Unknown"
        protocol = "Unknown"
        port_src = port_dst = None

        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            if packet.haslayer(TCP):
                protocol = "TCP"
                port_src = packet[TCP].sport
                port_dst = packet[TCP].dport
            elif packet.haslayer(UDP):
                protocol = "UDP"
                port_src = packet[UDP].sport
                port_dst = packet[UDP].dport
            elif packet.haslayer(ICMP):
                protocol = "ICMP"
            else:
                protocol = "Other"

        return PacketInfo(
            timestamp=datetime.now(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            size=len(packet),
            port_src=port_src,
            port_dst=port_dst,
            anomaly_score=anomaly_score,
            is_anomaly=is_anomaly,
            features=features,
            geo_location=None,  # Would be populated by geo service
            threat_indicators=explanation.get('reasons', [])
        )

    def _update_tracking(self, packet_info: PacketInfo, features: Dict):
        """Update various tracking statistics"""
        # Update connection tracking
        if packet_info.src_ip != "Unknown":
            conn_key = (
                f"{packet_info.src_ip}:{packet_info.port_src or 0}-"
                f"{packet_info.dst_ip}:{packet_info.port_dst or 0}"
            )
            conn = self.connection_tracker[conn_key]

            if not conn['first_seen']:
                conn['first_seen'] = packet_info.timestamp
            conn['last_seen'] = packet_info.timestamp
            conn['packets'] += 1
            conn['bytes'] += packet_info.size

            if packet_info.is_anomaly:
                conn['anomaly_count'] += 1

            conn['risk_score'] = conn['anomaly_count'] / conn['packets']

        # Update protocol stats
        self.protocol_stats[packet_info.protocol] += 1

        # Update port stats
        if packet_info.port_src:
            self.port_stats[packet_info.port_src] += 1
        if packet_info.port_dst:
            self.port_stats[packet_info.port_dst] += 1

        # Update IP reputation based on anomaly
        if packet_info.is_anomaly and packet_info.src_ip != "Unknown":
            rep = self.ip_reputation[packet_info.src_ip]
            rep['score'] = max(0.0, rep['score'] - 0.1)  # Decrease reputation
            rep['events'].append({
                'timestamp': packet_info.timestamp,
                'type': 'anomaly',
                'score': packet_info.anomaly_score
            })

    async def _handle_anomaly(self, packet_info: PacketInfo):
        """Handle detected anomaly"""
        logger.warning(
            "🚨 Anomaly detected: %s -> %s (Score: %.3f)",
            packet_info.src_ip,
            packet_info.dst_ip,
            packet_info.anomaly_score,
        )

        # Store in database
        await self.db_manager.store_anomaly(packet_info)

        # Trigger threat correlation
        await self._correlate_threat(packet_info)

    async def _correlate_threat(self, packet_info: PacketInfo):
        """Correlate with other threat indicators"""
        correlation = {
            'timestamp': packet_info.timestamp,
            'packet_info': packet_info,
            'related_events': [],
            'risk_level': 'low'
        }

        # Check for related anomalies in time window
        time_window = timedelta(minutes=5)
        related_anomalies = [
            a for a in self.anomaly_buffer
            if abs((a.timestamp - packet_info.timestamp).total_seconds()) < time_window.total_seconds()
            and (a.src_ip == packet_info.src_ip or a.dst_ip == packet_info.dst_ip)
        ]

        if len(related_anomalies) > 3:
            correlation['risk_level'] = 'high'
            correlation['related_events'] = related_anomalies

        self.threat_correlations.append(correlation)

    async def _update_baselines(self, features: Dict):
        """Update traffic baselines"""
        hour = datetime.now().hour

        # Update hourly patterns
        self.traffic_baselines['hourly_patterns'][hour].append(features.get('sbytes', 0))

        # Keep only last 30 days of data
        if len(self.traffic_baselines['hourly_patterns'][hour]) > 30 * 24:
            self.traffic_baselines['hourly_patterns'][hour] = \
                self.traffic_baselines['hourly_patterns'][hour][-30*24:]

        # Update protocol ratios
        total = sum(self.protocol_stats.values()) or 1
        for protocol, count in self.protocol_stats.items():
            self.traffic_baselines['protocol_ratios'][protocol] = count / total

    async def start_monitoring(self, interface: Optional[str] = None):
        """Start packet monitoring"""
        if self.is_monitoring:
            return

        # Capture the main event loop for auto-response triggering
        import asyncio
        self.event_loop = asyncio.get_running_loop()

        self.is_monitoring = True
        logger.info("🔍 Starting packet monitoring on interface: %s", interface or 'auto-detect')

        def packet_handler(packet):
            if not self.is_monitoring:
                return True
            # Use synchronous processing (like Streamlit does)
            self.process_packet_sync(packet)

        def sniffer_thread():
            """Run sniffer in a separate thread like Streamlit does"""
            try:
                from scapy.all import sniff
                logger.info("🎯 Starting packet sniffer thread...")
                # Use regular sniff() without iface for Windows compatibility
                sniff(
                    prn=packet_handler,
                    store=False,
                    stop_filter=lambda p: not self.is_monitoring
                )
                logger.info("📡 Packet sniffer thread stopped")
            except Exception as e:
                logger.error(f"❌ Sniffer thread error: {e}")
                self.is_monitoring = False

        try:
            # Start sniffer in a daemon thread (like Streamlit does)
            import threading
            self.sniffer = threading.Thread(target=sniffer_thread, daemon=True)
            self.sniffer.start()
            logger.info("✅ Packet monitoring thread started successfully")

        except Exception as e:
            logger.error("❌ Error starting packet monitoring: %s", e)
            self.is_monitoring = False

    async def stop_monitoring(self):
        """Stop packet monitoring"""
        if not self.is_monitoring:
            return

        logger.info("🛑 Stopping packet monitoring...")
        self.is_monitoring = False

        # Give the sniffer thread time to stop
        if self.sniffer:
            try:
                self.sniffer.join(timeout=2)
            except Exception as e:
                logger.debug("Sniffer stop error (normal): %s", e)
            finally:
                self.sniffer = None

    def is_active(self) -> bool:
        """Check if monitoring is active"""
        return self.is_monitoring

    async def get_overview_stats(self) -> Dict:
        """Get overview statistics"""
        total_anomalies = len(self.anomaly_buffer)
        anomaly_rate = (total_anomalies / self.packet_count * 100) if self.packet_count > 0 else 0

        return {
            'total_packets': self.packet_count,
            'total_anomalies': total_anomalies,
            'anomaly_rate': round(anomaly_rate, 2),
            'active_connections': len(self.connection_tracker),
            'protocols': dict(self.protocol_stats),
            'top_ports': dict(sorted(self.port_stats.items(), key=lambda x: x[1], reverse=True)[:10])
        }

    async def get_live_stats(self) -> Dict:
        """Get live statistics for real-time updates"""
        recent_packets = list(self.packet_buffer)[-100:]  # Last 100 packets
        recent_anomalies = [p for p in recent_packets if p.is_anomaly]

        return {
            'total_packets': self.packet_count,
            'recent_packets': len(recent_packets),
            'recent_anomalies': len(recent_anomalies),
            'anomaly_rate': round(len(recent_anomalies) / len(recent_packets) * 100, 2) if recent_packets else 0,
            'timestamp': datetime.now().isoformat()
        }

    async def get_recent_anomalies(self, limit: int = 100) -> List[Dict]:
        """Get recent anomalies"""
        anomalies = list(self.anomaly_buffer)[-limit:]
        # Build a compact serializable representation for recent anomalies
        items: List[Dict] = []
        for a in anomalies:
            items.append({
                'timestamp': a.timestamp.isoformat(),
                'src_ip': a.src_ip,
                'dst_ip': a.dst_ip,
                'protocol': a.protocol,
                'size': a.size,
                'anomaly_score': round(a.anomaly_score, 3),
                'threat_indicators': a.threat_indicators,
                'ports': "%s:%s" % (a.port_src or 'N/A', a.port_dst or 'N/A'),
            })

        return items

    async def get_risk_score(self) -> float:
        """Calculate current network risk score"""
        if not self.packet_buffer:
            return 0.0

        recent_packets = list(self.packet_buffer)[-100:]  # Last 100 packets
        recent_anomalies = [p for p in recent_packets if p.is_anomaly]

        if not recent_packets:
            return 0.0

        # Base score from anomaly rate
        anomaly_rate = len(recent_anomalies) / len(recent_packets)

        # Weight by severity of anomalies
        if recent_anomalies:
            avg_severity = np.mean([a.anomaly_score for a in recent_anomalies])
            risk_score = (anomaly_rate * 0.7) + (avg_severity * 0.3)
        else:
            risk_score = anomaly_rate

        return min(risk_score, 1.0)
