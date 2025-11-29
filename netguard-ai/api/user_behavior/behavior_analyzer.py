# User Behavior Analytics Engine
# NetGuard AI - Behavioral Analysis Module

import asyncio
import logging
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass, field
import numpy as np
from enum import Enum

logger = logging.getLogger(__name__)

class BehaviorType(Enum):
    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    ANOMALOUS = "anomalous"
    MALICIOUS = "malicious"

@dataclass
class UserProfile:
    user_id: str
    ip_addresses: List[str] = field(default_factory=list)
    typical_hours: List[int] = field(default_factory=list)  # Hours when user is typically active
    typical_protocols: Dict[str, float] = field(default_factory=dict)  # Protocol usage ratios
    typical_destinations: List[str] = field(default_factory=list)
    data_transfer_patterns: Dict[str, float] = field(default_factory=dict)
    connection_patterns: Dict[str, float] = field(default_factory=dict)
    baseline_established: bool = False
    risk_score: float = 0.0
    last_activity: Optional[datetime] = None
    behavior_type: BehaviorType = BehaviorType.NORMAL
    anomaly_count: int = 0

@dataclass
class DeviceProfile:
    device_id: str
    mac_address: Optional[str] = None
    ip_addresses: List[str] = field(default_factory=list)
    operating_system: Optional[str] = None
    device_type: str = "unknown"  # workstation, server, mobile, iot
    services: List[str] = field(default_factory=list)
    communication_patterns: Dict[str, float] = field(default_factory=dict)
    traffic_volume_baseline: Dict[str, float] = field(default_factory=dict)
    port_usage_patterns: Dict[int, float] = field(default_factory=dict)
    risk_score: float = 0.0
    last_seen: Optional[datetime] = None
    behavior_type: BehaviorType = BehaviorType.NORMAL
    anomaly_count: int = 0

@dataclass
class BehaviorAnomaly:
    timestamp: datetime
    entity_id: str  # user_id or device_id
    entity_type: str  # "user" or "device"
    anomaly_type: str
    severity: str  # low, medium, high, critical
    confidence: float
    description: str
    baseline_value: Optional[float] = None
    observed_value: Optional[float] = None
    deviation_score: float = 0.0
    related_events: List[Dict] = field(default_factory=list)

class BehaviorAnalyzer:
    def __init__(self, db_manager):
        self.db_manager = db_manager

        # Profile storage
        self.user_profiles: Dict[str, UserProfile] = {}
        self.device_profiles: Dict[str, DeviceProfile] = {}

        # Anomaly tracking
        self.behavior_anomalies = deque(maxlen=1000)
        self.anomaly_patterns = defaultdict(list)

        # Learning parameters
        self.baseline_period = timedelta(days=7)  # Need 7 days to establish baseline
        self.learning_rate = 0.1
        self.anomaly_threshold = 2.0  # Standard deviations

        # Behavioral tracking windows
        self.hourly_activity = defaultdict(lambda: defaultdict(int))
        self.daily_patterns = defaultdict(lambda: defaultdict(list))
        self.connection_graphs = defaultdict(set)

        # Analysis parameters
        self.analysis_intervals = {
            'real_time': timedelta(minutes=1),
            'short_term': timedelta(minutes=15),
            'medium_term': timedelta(hours=1),
            'long_term': timedelta(hours=24)
        }

        self.is_active = True

    async def initialize(self):
        """Initialize behavior analyzer"""
        logger.info("🧠 Initializing Behavior Analytics Engine...")

        # Load existing profiles from database
        await self._load_existing_profiles()

        # Start background analysis tasks
        asyncio.create_task(self._continuous_analysis_loop())

        logger.info("✅ Behavior Analytics Engine initialized")

    async def _load_existing_profiles(self):
        """Load existing user and device profiles from database"""
        try:
            # Load user profiles
            user_profiles = await self.db_manager.get_user_profiles()
            for profile_data in user_profiles:
                profile = UserProfile(**profile_data)
                self.user_profiles[profile.user_id] = profile

            # Load device profiles
            device_profiles = await self.db_manager.get_device_profiles()
            for profile_data in device_profiles:
                profile = DeviceProfile(**profile_data)
                self.device_profiles[profile.device_id] = profile

            logger.info(f"📥 Loaded {len(self.user_profiles)} user profiles and {len(self.device_profiles)} device profiles")

        except Exception as e:
            logger.warning(f"Could not load existing profiles: {e}")

    async def analyze_packet_behavior(self, packet_info: Dict) -> Optional[BehaviorAnomaly]:
        """Analyze a packet for behavioral anomalies"""
        src_ip = packet_info.get('src_ip')
        dst_ip = packet_info.get('dst_ip')
        protocol = packet_info.get('protocol')
        timestamp = packet_info.get('timestamp')
        size = packet_info.get('size', 0)

        if not src_ip or src_ip == "Unknown":
            return None

        # Update or create device profile
        device_profile = await self._update_device_profile(src_ip, packet_info)

        # Analyze for anomalies
        anomalies = []

        # Time-based analysis
        time_anomaly = await self._analyze_time_patterns(device_profile, timestamp)
        if time_anomaly:
            anomalies.append(time_anomaly)

        # Protocol analysis
        protocol_anomaly = await self._analyze_protocol_patterns(device_profile, protocol)
        if protocol_anomaly:
            anomalies.append(protocol_anomaly)

        # Volume analysis
        volume_anomaly = await self._analyze_volume_patterns(device_profile, size)
        if volume_anomaly:
            anomalies.append(volume_anomaly)

        # Destination analysis
        dest_anomaly = await self._analyze_destination_patterns(device_profile, dst_ip)
        if dest_anomaly:
            anomalies.append(dest_anomaly)

        # Return most severe anomaly
        if anomalies:
            most_severe = max(anomalies, key=lambda x: x.confidence)
            self.behavior_anomalies.append(most_severe)
            await self.db_manager.store_behavior_anomaly(most_severe)
            return most_severe

        return None

    async def _update_device_profile(self, ip_address: str, packet_info: Dict) -> DeviceProfile:
        """Update or create device profile based on packet"""
        device_id = ip_address  # Using IP as device ID for now

        if device_id not in self.device_profiles:
            # Create new device profile
            self.device_profiles[device_id] = DeviceProfile(
                device_id=device_id,
                ip_addresses=[ip_address],
                last_seen=datetime.now()
            )

        profile = self.device_profiles[device_id]

        # Update basic info
        if ip_address not in profile.ip_addresses:
            profile.ip_addresses.append(ip_address)

        profile.last_seen = datetime.now()

        # Update communication patterns
        protocol = packet_info.get('protocol', 'unknown')
        if protocol not in profile.communication_patterns:
            profile.communication_patterns[protocol] = 0
        profile.communication_patterns[protocol] += 1

        # Update traffic volume
        hour = datetime.now().hour
        if hour not in profile.traffic_volume_baseline:
            profile.traffic_volume_baseline[hour] = []
        profile.traffic_volume_baseline[hour].append(packet_info.get('size', 0))

        # Update port usage
        src_port = packet_info.get('port_src')
        dst_port = packet_info.get('port_dst')

        if src_port and src_port not in profile.port_usage_patterns:
            profile.port_usage_patterns[src_port] = 0
        if src_port:
            profile.port_usage_patterns[src_port] += 1

        if dst_port and dst_port not in profile.port_usage_patterns:
            profile.port_usage_patterns[dst_port] = 0
        if dst_port:
            profile.port_usage_patterns[dst_port] += 1

        # Check if baseline is established (need sufficient data)
        total_packets = sum(profile.communication_patterns.values())
        if total_packets > 100 and not profile.baseline_established:
            profile.baseline_established = True
            logger.info(f"📊 Baseline established for device {device_id}")

        return profile

    async def _analyze_time_patterns(self, profile: DeviceProfile, timestamp: datetime) -> Optional[BehaviorAnomaly]:
        """Analyze time-based behavioral patterns"""
        if not profile.baseline_established:
            return None

        current_hour = timestamp.hour

        # Get historical activity for this hour
        historical_activity = profile.traffic_volume_baseline.get(current_hour, [])

        if len(historical_activity) < 10:  # Not enough historical data
            return None

        # Calculate baseline statistics
        baseline_mean = np.mean(historical_activity)
        baseline_std = np.std(historical_activity)

        if baseline_std == 0:
            return None

        # Current activity level (packets in last 5 minutes)
        current_activity = sum(1 for p in profile.communication_patterns.values())

        # Calculate z-score
        z_score = abs(current_activity - baseline_mean) / baseline_std

        if z_score > self.anomaly_threshold:
            return BehaviorAnomaly(
                timestamp=timestamp,
                entity_id=profile.device_id,
                entity_type="device",
                anomaly_type="unusual_time_activity",
                severity=self._calculate_severity(z_score),
                confidence=min(z_score / 3.0, 1.0),
                description=f"Unusual activity at {current_hour}:00. Current: {current_activity}, Baseline: {baseline_mean:.1f}±{baseline_std:.1f}",
                baseline_value=baseline_mean,
                observed_value=current_activity,
                deviation_score=z_score
            )

        return None

    async def _analyze_protocol_patterns(self, profile: DeviceProfile, protocol: str) -> Optional[BehaviorAnomaly]:
        """Analyze protocol usage patterns"""
        if not profile.baseline_established:
            return None

        # Calculate current protocol distribution
        total_packets = sum(profile.communication_patterns.values())
        current_ratio = profile.communication_patterns.get(protocol, 0) / total_packets

        # Get historical protocol ratios (simplified)
        # In a full implementation, this would track historical ratios over time
        historical_ratios = {
            'TCP': 0.6, 'UDP': 0.3, 'ICMP': 0.05, 'Other': 0.05
        }

        expected_ratio = historical_ratios.get(protocol, 0.1)

        # Calculate deviation
        ratio_deviation = abs(current_ratio - expected_ratio)

        # Anomaly threshold for protocol deviation
        if ratio_deviation > 0.3:  # 30% deviation
            return BehaviorAnomaly(
                timestamp=datetime.now(),
                entity_id=profile.device_id,
                entity_type="device",
                anomaly_type="unusual_protocol_usage",
                severity=self._calculate_severity(ratio_deviation * 3),
                confidence=ratio_deviation,
                description=f"Unusual {protocol} usage. Current: {current_ratio:.2%}, Expected: {expected_ratio:.2%}",
                baseline_value=expected_ratio,
                observed_value=current_ratio,
                deviation_score=ratio_deviation
            )

        return None

    async def _analyze_volume_patterns(self, profile: DeviceProfile, packet_size: int) -> Optional[BehaviorAnomaly]:
        """Analyze traffic volume patterns"""
        if not profile.baseline_established:
            return None

        # Get all historical packet sizes
        all_sizes = []
        for hour_data in profile.traffic_volume_baseline.values():
            all_sizes.extend(hour_data)

        if len(all_sizes) < 50:
            return None

        # Calculate baseline statistics
        baseline_mean = np.mean(all_sizes)
        baseline_std = np.std(all_sizes)

        if baseline_std == 0:
            return None

        # Calculate z-score for current packet size
        z_score = abs(packet_size - baseline_mean) / baseline_std

        # Check for unusually large packets
        if z_score > 3.0 and packet_size > baseline_mean:
            return BehaviorAnomaly(
                timestamp=datetime.now(),
                entity_id=profile.device_id,
                entity_type="device",
                anomaly_type="unusual_packet_size",
                severity=self._calculate_severity(z_score),
                confidence=min(z_score / 5.0, 1.0),
                description=f"Unusually large packet. Size: {packet_size}, Baseline: {baseline_mean:.1f}±{baseline_std:.1f}",
                baseline_value=baseline_mean,
                observed_value=packet_size,
                deviation_score=z_score
            )

        return None

    async def _analyze_destination_patterns(self, profile: DeviceProfile, dst_ip: str) -> Optional[BehaviorAnomaly]:
        """Analyze destination communication patterns"""
        if not profile.baseline_established or not dst_ip or dst_ip == "Unknown":
            return None

        # Track new destinations
        if not hasattr(profile, '_known_destinations'):
            profile._known_destinations = set()

        # Check if this is a new destination
        if dst_ip not in profile._known_destinations:
            profile._known_destinations.add(dst_ip)

            # If we have many known destinations, flag new ones as potentially suspicious
            if len(profile._known_destinations) > 20:
                return BehaviorAnomaly(
                    timestamp=datetime.now(),
                    entity_id=profile.device_id,
                    entity_type="device",
                    anomaly_type="new_destination",
                    severity="medium",
                    confidence=0.5,
                    description=f"Communication with new destination: {dst_ip}",
                    observed_value=1.0,
                    deviation_score=1.0
                )

        return None

    def _calculate_severity(self, deviation_score: float) -> str:
        """Calculate severity based on deviation score"""
        if deviation_score > 4.0:
            return "critical"
        elif deviation_score > 3.0:
            return "high"
        elif deviation_score > 2.0:
            return "medium"
        else:
            return "low"

    async def _continuous_analysis_loop(self):
        """Continuous analysis of behavioral patterns"""
        logger.info("🔄 Starting continuous behavior analysis...")

        while self.is_active:
            try:
                # Periodic analysis tasks
                await self._update_risk_scores()
                await self._detect_pattern_changes()
                await self._cleanup_old_data()

                # Sleep for analysis interval
                await asyncio.sleep(300)  # 5 minutes

            except Exception as e:
                logger.error(f"Error in behavior analysis loop: {e}")
                await asyncio.sleep(60)

    async def _update_risk_scores(self):
        """Update risk scores for all profiles"""
        for profile in self.device_profiles.values():
            if profile.baseline_established:
                # Calculate risk score based on recent anomalies
                recent_anomalies = [
                    a for a in self.behavior_anomalies
                    if a.entity_id == profile.device_id
                    and (datetime.now() - a.timestamp) < timedelta(hours=24)
                ]

                if recent_anomalies:
                    avg_confidence = np.mean([a.confidence for a in recent_anomalies])
                    anomaly_frequency = len(recent_anomalies) / 24.0  # per hour

                    profile.risk_score = (avg_confidence * 0.7) + (min(anomaly_frequency, 1.0) * 0.3)
                    profile.anomaly_count = len(recent_anomalies)

                    # Classify behavior type
                    if profile.risk_score > 0.8:
                        profile.behavior_type = BehaviorType.MALICIOUS
                    elif profile.risk_score > 0.6:
                        profile.behavior_type = BehaviorType.ANOMALOUS
                    elif profile.risk_score > 0.3:
                        profile.behavior_type = BehaviorType.SUSPICIOUS
                    else:
                        profile.behavior_type = BehaviorType.NORMAL
                else:
                    profile.risk_score = max(0.0, profile.risk_score - 0.1)  # Decay risk score

    async def _detect_pattern_changes(self):
        """Detect changes in behavioral patterns"""
        # Advanced pattern analysis would go here
        pass

    async def _cleanup_old_data(self):
        """Clean up old behavioral data"""
        cutoff_date = datetime.now() - timedelta(days=30)

        # Clean up old anomalies
        self.behavior_anomalies = deque(
            [a for a in self.behavior_anomalies if a.timestamp > cutoff_date],
            maxlen=1000
        )

        # Clean up old traffic data from profiles
        for profile in self.device_profiles.values():
            for hour in profile.traffic_volume_baseline:
                # Keep only last 30 days of data per hour
                profile.traffic_volume_baseline[hour] = \
                    profile.traffic_volume_baseline[hour][-30:]

    async def get_profiles(self) -> Dict:
        """Get all behavioral profiles"""
        return {
            'user_profiles': {
                uid: {
                    'user_id': profile.user_id,
                    'ip_addresses': profile.ip_addresses,
                    'risk_score': profile.risk_score,
                    'behavior_type': profile.behavior_type.value,
                    'baseline_established': profile.baseline_established,
                    'last_activity': profile.last_activity.isoformat() if profile.last_activity else None,
                    'anomaly_count': profile.anomaly_count
                }
                for uid, profile in self.user_profiles.items()
            },
            'device_profiles': {
                did: {
                    'device_id': profile.device_id,
                    'ip_addresses': profile.ip_addresses,
                    'device_type': profile.device_type,
                    'risk_score': profile.risk_score,
                    'behavior_type': profile.behavior_type.value,
                    'baseline_established': profile.baseline_established,
                    'last_seen': profile.last_seen.isoformat() if profile.last_seen else None,
                    'anomaly_count': profile.anomaly_count,
                    'communication_patterns': profile.communication_patterns
                }
                for did, profile in self.device_profiles.items()
            }
        }

    async def get_anomalies(self, limit: int = 100) -> List[Dict]:
        """Get recent behavioral anomalies"""
        recent_anomalies = list(self.behavior_anomalies)[-limit:]

        return [
            {
                'timestamp': anomaly.timestamp.isoformat(),
                'entity_id': anomaly.entity_id,
                'entity_type': anomaly.entity_type,
                'anomaly_type': anomaly.anomaly_type,
                'severity': anomaly.severity,
                'confidence': anomaly.confidence,
                'description': anomaly.description,
                'baseline_value': anomaly.baseline_value,
                'observed_value': anomaly.observed_value,
                'deviation_score': anomaly.deviation_score
            }
            for anomaly in recent_anomalies
        ]

    async def get_risk_score(self) -> float:
        """Get overall behavioral risk score"""
        if not self.device_profiles:
            return 0.0

        # Calculate average risk score across all devices
        risk_scores = [p.risk_score for p in self.device_profiles.values() if p.baseline_established]

        if not risk_scores:
            return 0.0

        return np.mean(risk_scores)

    async def get_high_risk_entities(self) -> List[Dict]:
        """Get entities with high risk scores"""
        high_risk = []

        # Check device profiles
        for profile in self.device_profiles.values():
            if profile.risk_score > 0.6:
                high_risk.append({
                    'entity_id': profile.device_id,
                    'entity_type': 'device',
                    'risk_score': profile.risk_score,
                    'behavior_type': profile.behavior_type.value,
                    'anomaly_count': profile.anomaly_count,
                    'last_seen': profile.last_seen.isoformat() if profile.last_seen else None
                })

        # Check user profiles
        for profile in self.user_profiles.values():
            if profile.risk_score > 0.6:
                high_risk.append({
                    'entity_id': profile.user_id,
                    'entity_type': 'user',
                    'risk_score': profile.risk_score,
                    'behavior_type': profile.behavior_type.value,
                    'anomaly_count': profile.anomaly_count,
                    'last_activity': profile.last_activity.isoformat() if profile.last_activity else None
                })

        # Sort by risk score
        high_risk.sort(key=lambda x: x['risk_score'], reverse=True)

        return high_risk
