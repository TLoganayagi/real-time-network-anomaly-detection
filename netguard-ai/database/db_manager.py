# Database Manager
# NetGuard AI - Data Storage and Retrieval System

import logging
from typing import Dict, List
from datetime import datetime, timedelta
import json
import aiosqlite
from pathlib import Path

logger = logging.getLogger(__name__)

class DatabaseManager:
    def __init__(self, db_path: str = "netguard_ai.db"):
        self.db_path = db_path
        self.connection_pool = None

        # Table schemas
        self.schemas = {
            'packets': '''
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    port_src INTEGER,
                    port_dst INTEGER,
                    anomaly_score REAL NOT NULL,
                    is_anomaly BOOLEAN NOT NULL,
                    features TEXT,
                    threat_indicators TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'anomalies': '''
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    anomaly_score REAL NOT NULL,
                    anomaly_type TEXT,
                    severity TEXT,
                    description TEXT,
                    features TEXT,
                    threat_indicators TEXT,
                    resolved BOOLEAN DEFAULT FALSE,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'threat_indicators': '''
                CREATE TABLE IF NOT EXISTS threat_indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_type TEXT NOT NULL,
                    value TEXT NOT NULL UNIQUE,
                    threat_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    source TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    description TEXT,
                    tags TEXT,
                    geo_location TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'behavior_anomalies': '''
                CREATE TABLE IF NOT EXISTS behavior_anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    anomaly_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    description TEXT,
                    baseline_value REAL,
                    observed_value REAL,
                    deviation_score REAL,
                    related_events TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'user_profiles': '''
                CREATE TABLE IF NOT EXISTS user_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL UNIQUE,
                    ip_addresses TEXT,
                    typical_hours TEXT,
                    typical_protocols TEXT,
                    typical_destinations TEXT,
                    data_transfer_patterns TEXT,
                    connection_patterns TEXT,
                    baseline_established BOOLEAN DEFAULT FALSE,
                    risk_score REAL DEFAULT 0.0,
                    last_activity TEXT,
                    behavior_type TEXT DEFAULT 'normal',
                    anomaly_count INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'device_profiles': '''
                CREATE TABLE IF NOT EXISTS device_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL UNIQUE,
                    mac_address TEXT,
                    ip_addresses TEXT,
                    operating_system TEXT,
                    device_type TEXT DEFAULT 'unknown',
                    services TEXT,
                    communication_patterns TEXT,
                    traffic_volume_baseline TEXT,
                    port_usage_patterns TEXT,
                    risk_score REAL DEFAULT 0.0,
                    last_seen TEXT,
                    behavior_type TEXT DEFAULT 'normal',
                    anomaly_count INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'responses': '''
                CREATE TABLE IF NOT EXISTS responses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    response_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    threat_data TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    actions TEXT NOT NULL,
                    status TEXT NOT NULL,
                    execution_log TEXT,
                    success_rate REAL DEFAULT 0.0,
                    completion_time TEXT,
                    error_message TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'security_events': '''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    description TEXT,
                    threat_data TEXT,
                    response_actions TEXT,
                    status TEXT DEFAULT 'open',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'traffic_baselines': '''
                CREATE TABLE IF NOT EXISTS traffic_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    baseline_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    time_period TEXT NOT NULL,
                    baseline_data TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''',

            'geo_threats': '''
                CREATE TABLE IF NOT EXISTS geo_threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    country TEXT NOT NULL,
                    country_code TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    threat_count INTEGER DEFAULT 0,
                    threat_types TEXT,
                    risk_score REAL DEFAULT 0.0,
                    last_updated TEXT DEFAULT CURRENT_TIMESTAMP
                )
            '''
        }

    async def initialize(self):
        """Initialize database and create tables"""
        logger.info("🗄️ Initializing Database Manager...")

        # Create database directory if it doesn't exist
        db_dir = Path(self.db_path).parent
        db_dir.mkdir(parents=True, exist_ok=True)

        # Create tables
        async with aiosqlite.connect(self.db_path) as db:
            for table_name, schema in self.schemas.items():
                await db.execute(schema)

            # Create indexes for better performance
            await self._create_indexes(db)

            await db.commit()

        logger.info("✅ Database initialized successfully")

    async def _create_indexes(self, db):
        """Create database indexes for better performance"""
        indexes = [
            "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip)",
            "CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(dst_ip)",
            "CREATE INDEX IF NOT EXISTS idx_packets_anomaly ON packets(is_anomaly)",

            "CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_anomalies_src_ip ON anomalies(src_ip)",
            "CREATE INDEX IF NOT EXISTS idx_anomalies_severity ON anomalies(severity)",

            "CREATE INDEX IF NOT EXISTS idx_threat_indicators_type ON threat_indicators(ioc_type)",
            "CREATE INDEX IF NOT EXISTS idx_threat_indicators_value ON threat_indicators(value)",

            "CREATE INDEX IF NOT EXISTS idx_behavior_anomalies_entity ON behavior_anomalies(entity_id)",
            "CREATE INDEX IF NOT EXISTS idx_behavior_anomalies_timestamp ON behavior_anomalies(timestamp)",

            "CREATE INDEX IF NOT EXISTS idx_responses_timestamp ON responses(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_responses_status ON responses(status)",

            "CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity)"
        ]

        for index in indexes:
            await db.execute(index)

    async def health_check(self) -> bool:
        """Check database health"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("SELECT 1")
                return True
        except Exception as e:
            logger.error(f"Database health check failed: {e}")
            return False

    async def store_packet(self, packet_info: Dict):
        """Store packet information"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT INTO packets (
                        timestamp, src_ip, dst_ip, protocol, size,
                        port_src, port_dst, anomaly_score, is_anomaly,
                        features, threat_indicators
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    packet_info['timestamp'].isoformat(),
                    packet_info['src_ip'],
                    packet_info['dst_ip'],
                    packet_info['protocol'],
                    packet_info['size'],
                    packet_info.get('port_src'),
                    packet_info.get('port_dst'),
                    packet_info['anomaly_score'],
                    packet_info['is_anomaly'],
                    json.dumps(packet_info.get('features', {})),
                    json.dumps(packet_info.get('threat_indicators', []))
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing packet: {e}")

    async def store_anomaly(self, packet_info):
        """Store anomaly information"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT INTO anomalies (
                        timestamp, src_ip, dst_ip, protocol, anomaly_score,
                        anomaly_type, severity, description, features, threat_indicators
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    packet_info.timestamp.isoformat(),
                    packet_info.src_ip,
                    packet_info.dst_ip,
                    packet_info.protocol,
                    packet_info.anomaly_score,
                    'packet_anomaly',
                    'high' if packet_info.anomaly_score > 0.8 else 'medium',
                    f"Anomaly detected with score {packet_info.anomaly_score:.3f}",
                    json.dumps(packet_info.features),
                    json.dumps(packet_info.threat_indicators or [])
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing anomaly: {e}")

    async def store_threat_indicator(self, indicator):
        """Store threat indicator"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT OR REPLACE INTO threat_indicators (
                        ioc_type, value, threat_type, confidence, source,
                        first_seen, last_seen, description, tags, geo_location
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    indicator.ioc_type,
                    indicator.value,
                    indicator.threat_type,
                    indicator.confidence,
                    indicator.source,
                    indicator.first_seen.isoformat(),
                    indicator.last_seen.isoformat(),
                    indicator.description,
                    json.dumps(indicator.tags),
                    json.dumps(indicator.geo_location) if indicator.geo_location else None
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing threat indicator: {e}")

    async def store_behavior_anomaly(self, anomaly):
        """Store behavioral anomaly"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT INTO behavior_anomalies (
                        timestamp, entity_id, entity_type, anomaly_type, severity,
                        confidence, description, baseline_value, observed_value,
                        deviation_score, related_events
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    anomaly.timestamp.isoformat(),
                    anomaly.entity_id,
                    anomaly.entity_type,
                    anomaly.anomaly_type,
                    anomaly.severity,
                    anomaly.confidence,
                    anomaly.description,
                    anomaly.baseline_value,
                    anomaly.observed_value,
                    anomaly.deviation_score,
                    json.dumps(anomaly.related_events)
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing behavior anomaly: {e}")

    async def store_response(self, response):
        """Store threat response"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT OR REPLACE INTO responses (
                        response_id, timestamp, threat_data, rule_id, actions,
                        status, execution_log, success_rate, completion_time, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    response.response_id,
                    response.timestamp.isoformat(),
                    json.dumps(response.threat_data),
                    response.rule_id,
                    json.dumps([a.value for a in response.actions]),
                    response.status.value,
                    json.dumps(response.execution_log),
                    response.success_rate,
                    response.completion_time.isoformat() if response.completion_time else None,
                    response.error_message
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing response: {e}")

    async def store_security_event(self, event: Dict):
        """Store security event"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute('''
                    INSERT INTO security_events (
                        timestamp, event_type, severity, source_ip, destination_ip,
                        description, threat_data, response_actions
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    event.get('timestamp'),
                    event.get('event_type'),
                    event.get('severity', 'medium'),
                    event.get('source_ip'),
                    event.get('destination_ip'),
                    event.get('description'),
                    json.dumps(event.get('threat_data', {})),
                    json.dumps(event.get('response_actions', []))
                ))
                await db.commit()
        except Exception as e:
            logger.error(f"Error storing security event: {e}")

    async def get_threat_indicators(self) -> List[Dict]:
        """Get all threat indicators"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                async with db.execute('''
                    SELECT * FROM threat_indicators
                    WHERE datetime(last_seen) > datetime('now', '-30 days')
                    ORDER BY last_seen DESC
                ''') as cursor:
                    rows = await cursor.fetchall()

                    indicators = []
                    for row in rows:
                        indicator = {
                            'ioc_type': row[1],
                            'value': row[2],
                            'threat_type': row[3],
                            'confidence': row[4],
                            'source': row[5],
                            'first_seen': datetime.fromisoformat(row[6]),
                            'last_seen': datetime.fromisoformat(row[7]),
                            'description': row[8],
                            'tags': json.loads(row[9]) if row[9] else [],
                            'geo_location': json.loads(row[10]) if row[10] else None
                        }
                        indicators.append(indicator)

                    return indicators
        except Exception as e:
            logger.error(f"Error getting threat indicators: {e}")
            return []

    async def get_user_profiles(self) -> List[Dict]:
        """Get all user profiles"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                async with db.execute('SELECT * FROM user_profiles') as cursor:
                    rows = await cursor.fetchall()

                    profiles = []
                    for row in rows:
                        profile = {
                            'user_id': row[1],
                            'ip_addresses': json.loads(row[2]) if row[2] else [],
                            'typical_hours': json.loads(row[3]) if row[3] else [],
                            'typical_protocols': json.loads(row[4]) if row[4] else {},
                            'typical_destinations': json.loads(row[5]) if row[5] else [],
                            'data_transfer_patterns': json.loads(row[6]) if row[6] else {},
                            'connection_patterns': json.loads(row[7]) if row[7] else {},
                            'baseline_established': bool(row[8]),
                            'risk_score': row[9],
                            'last_activity': datetime.fromisoformat(row[10]) if row[10] else None,
                            'behavior_type': row[11],
                            'anomaly_count': row[12]
                        }
                        profiles.append(profile)

                    return profiles
        except Exception as e:
            logger.error(f"Error getting user profiles: {e}")
            return []

    async def get_device_profiles(self) -> List[Dict]:
        """Get all device profiles"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                async with db.execute('SELECT * FROM device_profiles') as cursor:
                    rows = await cursor.fetchall()

                    profiles = []
                    for row in rows:
                        profile = {
                            'device_id': row[1],
                            'mac_address': row[2],
                            'ip_addresses': json.loads(row[3]) if row[3] else [],
                            'operating_system': row[4],
                            'device_type': row[5],
                            'services': json.loads(row[6]) if row[6] else [],
                            'communication_patterns': json.loads(row[7]) if row[7] else {},
                            'traffic_volume_baseline': json.loads(row[8]) if row[8] else {},
                            'port_usage_patterns': json.loads(row[9]) if row[9] else {},
                            'risk_score': row[10],
                            'last_seen': datetime.fromisoformat(row[11]) if row[11] else None,
                            'behavior_type': row[12],
                            'anomaly_count': row[13]
                        }
                        profiles.append(profile)

                    return profiles
        except Exception as e:
            logger.error(f"Error getting device profiles: {e}")
            return []

    async def get_traffic_baselines(self) -> Dict:
        """Get traffic baselines"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                async with db.execute('SELECT * FROM traffic_baselines') as cursor:
                    rows = await cursor.fetchall()

                    baselines = {}
                    for row in rows:
                        baseline_type = row[1]
                        if baseline_type not in baselines:
                            baselines[baseline_type] = {}

                        entity_id = row[2]
                        time_period = row[3]
                        baseline_data = json.loads(row[4])

                        if entity_id not in baselines[baseline_type]:
                            baselines[baseline_type][entity_id] = {}

                        baselines[baseline_type][entity_id][time_period] = baseline_data

                    return baselines
        except Exception as e:
            logger.error(f"Error getting traffic baselines: {e}")
            return {}

    async def get_recent_anomalies(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """Get recent anomalies"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                async with db.execute('''
                    SELECT * FROM anomalies
                    WHERE datetime(timestamp) > datetime('now', '-{} hours')
                    ORDER BY timestamp DESC
                    LIMIT ?
                '''.format(hours), (limit,)) as cursor:
                    rows = await cursor.fetchall()

                    anomalies = []
                    for row in rows:
                        anomaly = {
                            'id': row[0],
                            'timestamp': row[1],
                            'src_ip': row[2],
                            'dst_ip': row[3],
                            'protocol': row[4],
                            'anomaly_score': row[5],
                            'anomaly_type': row[6],
                            'severity': row[7],
                            'description': row[8],
                            'features': json.loads(row[9]) if row[9] else {},
                            'threat_indicators': json.loads(row[10]) if row[10] else [],
                            'resolved': bool(row[11])
                        }
                        anomalies.append(anomaly)

                    return anomalies
        except Exception as e:
            logger.error(f"Error getting recent anomalies: {e}")
            return []

    async def get_statistics(self) -> Dict:
        """Get database statistics"""
        try:
            stats = {}

            async with aiosqlite.connect(self.db_path) as db:
                # Packet statistics
                async with db.execute('SELECT COUNT(*) FROM packets') as cursor:
                    stats['total_packets'] = (await cursor.fetchone())[0]

                # Anomaly statistics
                async with db.execute('SELECT COUNT(*) FROM anomalies') as cursor:
                    stats['total_anomalies'] = (await cursor.fetchone())[0]

                # Threat indicator statistics
                async with db.execute('SELECT COUNT(*) FROM threat_indicators') as cursor:
                    stats['total_indicators'] = (await cursor.fetchone())[0]

                # Recent activity (last 24 hours)
                async with db.execute('''
                    SELECT COUNT(*) FROM packets
                    WHERE datetime(timestamp) > datetime('now', '-24 hours')
                ''') as cursor:
                    stats['packets_24h'] = (await cursor.fetchone())[0]

                async with db.execute('''
                    SELECT COUNT(*) FROM anomalies
                    WHERE datetime(timestamp) > datetime('now', '-24 hours')
                ''') as cursor:
                    stats['anomalies_24h'] = (await cursor.fetchone())[0]

                # Database size (pragma calls combined)
                async with db.execute(
                    "SELECT page_count * page_size as size "
                    "FROM pragma_page_count(), pragma_page_size()"
                ) as cursor:
                    stats['database_size_bytes'] = (await cursor.fetchone())[0]

            return stats
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {}

    async def cleanup_old_data(self, days: int = 30):
        """Clean up old data"""
        try:
            cutoff_date = datetime.now() - timedelta(days=days)

            async with aiosqlite.connect(self.db_path) as db:
                # Clean up old packets (keep anomalies longer)
                await db.execute('''
                    DELETE FROM packets
                    WHERE datetime(timestamp) < ? AND is_anomaly = FALSE
                ''', (cutoff_date.isoformat(),))

                # Clean up old security events
                await db.execute('''
                    DELETE FROM security_events
                    WHERE datetime(timestamp) < ?
                ''', (cutoff_date.isoformat(),))

                # Clean up old responses
                await db.execute('''
                    DELETE FROM responses
                    WHERE datetime(timestamp) < ?
                ''', (cutoff_date.isoformat(),))

                await db.commit()

                # Vacuum database to reclaim space
                await db.execute('VACUUM')

            logger.info(f"🧹 Cleaned up data older than {days} days")
        except Exception as e:
            logger.error(f"Error cleaning up old data: {e}")

    async def close(self):
        """Close database connections"""
        logger.info("🔒 Closing database connections")
        # In a real implementation with connection pooling,
        # this would close all connections in the pool
