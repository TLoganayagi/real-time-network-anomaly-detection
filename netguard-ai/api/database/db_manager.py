"""
NetGuard AI - Database Manager
Handles all database operations for the security platform
"""

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any
import aiosqlite
from sqlalchemy import Column, Integer, String, DateTime, Float, Boolean, Text, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

logger = logging.getLogger(__name__)

Base = declarative_base()

class ThreatEvent(Base):
    """Database model for threat events"""
    __tablename__ = "threat_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    source_ip = Column(String(45))  # IPv6 support
    dest_ip = Column(String(45))
    source_port = Column(Integer)
    dest_port = Column(Integer)
    protocol = Column(String(10))
    threat_type = Column(String(50))
    severity = Column(String(20))
    confidence = Column(Float)
    description = Column(Text)
    raw_data = Column(JSON)
    resolved = Column(Boolean, default=False)
    response_action = Column(String(100))

class NetworkMetrics(Base):
    """Database model for network metrics"""
    __tablename__ = "network_metrics"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    bytes_sent = Column(Integer)
    bytes_received = Column(Integer)
    packets_sent = Column(Integer)
    packets_received = Column(Integer)
    connections_active = Column(Integer)
    cpu_usage = Column(Float)
    memory_usage = Column(Float)
    interface_name = Column(String(50))

class UserBehavior(Base):
    """Database model for user behavior analytics"""
    __tablename__ = "user_behavior"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    user_id = Column(String(100))
    device_id = Column(String(100))
    activity_type = Column(String(50))
    data_volume = Column(Integer)
    duration = Column(Integer)  # in seconds
    anomaly_score = Column(Float)
    risk_level = Column(String(20))
    location = Column(String(100))
    additional_data = Column(JSON)

class ThreatIntelligence(Base):
    """Database model for threat intelligence data"""
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    ioc_type = Column(String(20))  # IP, domain, hash, etc.
    ioc_value = Column(String(500))
    threat_type = Column(String(50))
    malware_family = Column(String(100))
    confidence = Column(Float)
    source = Column(String(50))
    first_seen = Column(DateTime)
    last_seen = Column(DateTime)
    tags = Column(JSON)
    additional_info = Column(JSON)

class DatabaseManager:
    """Manages all database operations for NetGuard AI"""

    def __init__(self):
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///data/netguard.db")
        self.engine = None
        self.async_session = None
        # Derive a sqlite filesystem path for lightweight checks (if applicable)
        self.db_path = None
        try:
            if self.database_url and self.database_url.startswith("sqlite"):
                # expected formats: sqlite:///path/to/db or sqlite:///:memory:
                if self.database_url.startswith("sqlite:///"):
                    self.db_path = self.database_url.replace("sqlite:///", "")
                else:
                    # fallback: strip scheme
                    self.db_path = self.database_url.replace("sqlite://", "")
        except Exception:
            self.db_path = None

    async def initialize(self):
        """Initialize the database connection and create tables"""
        try:
            if self.database_url.startswith("sqlite"):
                # For SQLite, use aiosqlite
                self.engine = create_async_engine(
                    self.database_url.replace("sqlite://", "sqlite+aiosqlite://"),
                    echo=False
                )
            else:
                # For PostgreSQL or other databases
                self.engine = create_async_engine(self.database_url, echo=False)

            self.async_session = async_sessionmaker(
                self.engine, class_=AsyncSession, expire_on_commit=False
            )

            # Create tables if they don't exist
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            logger.info("Database initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise

    async def close(self):
        """Close database connections"""
        if self.engine:
            await self.engine.dispose()

    async def store_threat_event(self, event_data: Dict[str, Any]) -> int:
        """Store a threat event in the database"""
        try:
            async with self.async_session() as session:
                threat_event = ThreatEvent(
                    source_ip=event_data.get("source_ip"),
                    dest_ip=event_data.get("dest_ip"),
                    source_port=event_data.get("source_port"),
                    dest_port=event_data.get("dest_port"),
                    protocol=event_data.get("protocol"),
                    threat_type=event_data.get("threat_type"),
                    severity=event_data.get("severity"),
                    confidence=event_data.get("confidence"),
                    description=event_data.get("description"),
                    raw_data=event_data.get("raw_data"),
                    response_action=event_data.get("response_action")
                )

                session.add(threat_event)
                await session.commit()
                await session.refresh(threat_event)

                logger.info(f"Stored threat event with ID: {threat_event.id}")
                return threat_event.id

        except Exception as e:
            logger.error(f"Failed to store threat event: {e}")
            raise

    async def get_recent_threats(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """Get recent threat events"""
        try:
            async with self.async_session() as session:
                since = datetime.utcnow() - timedelta(hours=hours)

                result = await session.execute(
                    """
                    SELECT * FROM threat_events
                    WHERE timestamp >= ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (since, limit)
                )

                threats = []
                for row in result.fetchall():
                    threats.append({
                        "id": row[0],
                        "timestamp": row[1],
                        "source_ip": row[2],
                        "dest_ip": row[3],
                        "source_port": row[4],
                        "dest_port": row[5],
                        "protocol": row[6],
                        "threat_type": row[7],
                        "severity": row[8],
                        "confidence": row[9],
                        "description": row[10],
                        "resolved": row[12]
                    })

                return threats

        except Exception as e:
            logger.error(f"Failed to get recent threats: {e}")
            return []

    async def store_network_metrics(self, metrics: Dict[str, Any]) -> bool:
        """Store network metrics"""
        try:
            async with self.async_session() as session:
                network_metric = NetworkMetrics(
                    bytes_sent=metrics.get("bytes_sent", 0),
                    bytes_received=metrics.get("bytes_received", 0),
                    packets_sent=metrics.get("packets_sent", 0),
                    packets_received=metrics.get("packets_received", 0),
                    connections_active=metrics.get("connections_active", 0),
                    cpu_usage=metrics.get("cpu_usage", 0.0),
                    memory_usage=metrics.get("memory_usage", 0.0),
                    interface_name=metrics.get("interface_name", "unknown")
                )

                session.add(network_metric)
                await session.commit()

                return True

        except Exception as e:
            logger.error(f"Failed to store network metrics: {e}")
            return False

    async def store_user_behavior(self, behavior_data: Dict[str, Any]) -> bool:
        """Store user behavior data"""
        try:
            async with self.async_session() as session:
                behavior = UserBehavior(
                    user_id=behavior_data.get("user_id"),
                    device_id=behavior_data.get("device_id"),
                    activity_type=behavior_data.get("activity_type"),
                    data_volume=behavior_data.get("data_volume", 0),
                    duration=behavior_data.get("duration", 0),
                    anomaly_score=behavior_data.get("anomaly_score", 0.0),
                    risk_level=behavior_data.get("risk_level", "low"),
                    location=behavior_data.get("location"),
                    additional_data=behavior_data.get("additional_data")
                )

                session.add(behavior)
                await session.commit()

                return True
        except Exception as e:
            logger.error(f"Failed to store user behavior: {e}")
            return False

    async def store_threat_intel(self, intel_data: Dict[str, Any]) -> bool:
        """Store threat intelligence data"""
        try:
            async with self.async_session() as session:
                intel = ThreatIntelligence(
                    ioc_type=intel_data.get("ioc_type"),
                    ioc_value=intel_data.get("ioc_value"),
                    threat_type=intel_data.get("threat_type"),
                    malware_family=intel_data.get("malware_family"),
                    confidence=intel_data.get("confidence", 0.5),
                    source=intel_data.get("source"),
                    first_seen=intel_data.get("first_seen"),
                    last_seen=intel_data.get("last_seen"),
                    tags=intel_data.get("tags", []),
                    additional_info=intel_data.get("additional_info")
                )

                session.add(intel)
                await session.commit()

                return True
        except Exception as e:
            logger.error(f"Failed to store threat intelligence: {e}")
            return False

    async def get_threat_stats(self, hours: int = 24) -> Dict[str, Any]:
        """Get threat statistics for the dashboard"""
        try:
            async with self.async_session() as session:
                since = datetime.utcnow() - timedelta(hours=hours)

                # Get total threats
                total_result = await session.execute(
                    "SELECT COUNT(*) FROM threat_events WHERE timestamp >= ?",
                    (since,)
                )
                total_threats = total_result.fetchone()[0]

                # Get threats by severity
                severity_result = await session.execute(
                    """
                    SELECT severity, COUNT(*)
                    FROM threat_events
                    WHERE timestamp >= ?
                    GROUP BY severity
                    """,
                    (since,)
                )

                severity_stats = {}
                for row in severity_result.fetchall():
                    severity_stats[row[0]] = row[1]

                # Get top threat types
                type_result = await session.execute(
                    """
                    SELECT threat_type, COUNT(*)
                    FROM threat_events
                    WHERE timestamp >= ?
                    GROUP BY threat_type
                    ORDER BY COUNT(*) DESC
                    LIMIT 5
                    """,
                    (since,)
                )

                top_threats = []
                for row in type_result.fetchall():
                    top_threats.append({"type": row[0], "count": row[1]})

                return {
                    "total_threats": total_threats,
                    "severity_breakdown": severity_stats,
                    "top_threat_types": top_threats,
                    "time_period_hours": hours
                }

        except Exception as e:
            logger.error(f"Failed to get threat stats: {e}")
            return {
                "total_threats": 0,
                "severity_breakdown": {},
                "top_threat_types": [],
                "time_period_hours": hours
            }

    async def update_threat_status(self, threat_id: int, resolved: bool = True,
                                 response_action: str = None) -> bool:
        """Update the status of a threat event"""
        try:
            async with self.async_session() as session:
                result = await session.execute(
                    "SELECT * FROM threat_events WHERE id = ?",
                    (threat_id,)
                )

                threat = result.fetchone()
                if not threat:
                    logger.warning(f"Threat event {threat_id} not found")
                    return False

                update_query = "UPDATE threat_events SET resolved = ?"
                params = [resolved]

                if response_action:
                    update_query += ", response_action = ?"
                    params.append(response_action)

                update_query += " WHERE id = ?"
                params.append(threat_id)

                await session.execute(update_query, params)
                await session.commit()

                logger.info(f"Updated threat event {threat_id} status")
                return True

        except Exception as e:
            logger.error(f"Failed to update threat status: {e}")
            return False

    async def cleanup_old_data(self, days: int = 30) -> bool:
        """Clean up old data from the database"""
        try:
            async with self.async_session() as session:
                cutoff_date = datetime.utcnow() - timedelta(days=days)

                # Clean up old resolved threats
                await session.execute(
                    "DELETE FROM threat_events WHERE timestamp < ? AND resolved = 1",
                    (cutoff_date,)
                )

                # Clean up old network metrics (keep only recent data)
                metrics_cutoff = datetime.utcnow() - timedelta(days=7)  # Keep 7 days of metrics
                await session.execute(
                    "DELETE FROM network_metrics WHERE timestamp < ?",
                    (metrics_cutoff,)
                )

                await session.commit()

                logger.info(f"Cleaned up data older than {days} days")
                return True

        except Exception as e:
            logger.error(f"Failed to cleanup old data: {e}")
            return False

    async def store_threat_indicator(self, indicator):
        """Store threat indicator"""
        try:
            async with self.async_session() as session:
                # For now, store in a simple format - you can expand this later
                threat_data = {
                    'ioc_type': getattr(indicator, 'ioc_type', 'unknown'),
                    'value': getattr(indicator, 'value', str(indicator)),
                    'threat_type': getattr(indicator, 'threat_type', 'malware'),
                    'confidence': getattr(indicator, 'confidence', 0.5),
                    'source': getattr(indicator, 'source', 'threat_feed'),
                    'description': getattr(indicator, 'description', 'Threat indicator'),
                }

                event = ThreatEvent(
                    threat_type=threat_data['threat_type'],
                    severity='medium',
                    confidence=threat_data['confidence'],
                    description=threat_data['description'],
                    raw_data=threat_data
                )

                session.add(event)
                await session.commit()

                logger.debug("Stored threat indicator: %s", threat_data.get('value'))

        except Exception as e:
            logger.error(f"Error storing threat indicator: {e}")

    async def health_check(self) -> bool:
        """Check database health"""
        try:
            # Simple SQLite connection test
            async with aiosqlite.connect(self.db_path) as db:
                cursor = await db.execute("SELECT 1")
                result = await cursor.fetchone()
                return result is not None
        except Exception as e:
            logger.error(f"Database health check failed: {e}")
            return False

# Global database manager instance
db_manager = DatabaseManager()
