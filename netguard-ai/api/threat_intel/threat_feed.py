# Threat Intelligence Engine
# NetGuard AI - External Threat Feed Integration

import asyncio
import aiohttp
import logging
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass
from collections import defaultdict, deque
import hashlib


logger = logging.getLogger(__name__)

@dataclass
class ThreatIndicator:
    ioc_type: str  # ip, domain, hash, url
    value: str
    threat_type: str  # malware, phishing, c2, botnet, etc.
    confidence: float
    source: str
    first_seen: datetime
    last_seen: datetime
    description: str
    tags: List[str]
    geo_location: Optional[Dict] = None

@dataclass
class GeoThreat:
    country: str
    country_code: str
    latitude: float
    longitude: float
    threat_count: int
    threat_types: List[str]
    risk_score: float

class ThreatIntelligence:
    def __init__(self, db_manager):
        self.db_manager = db_manager

        # Threat feed configurations
        self.threat_feeds = {
            'abuse_ch': {
                'malware_bazaar': 'https://bazaar.abuse.ch/export/json/recent/',
                'feodo_tracker': 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
                'urlhaus': 'https://urlhaus.abuse.ch/downloads/json_recent/'
            },
            'alienvault': {
                'otx_indicators': 'https://otx.alienvault.com/api/v1/indicators/export'
            },
            'talos': {
                'ip_reputation': 'https://talosintelligence.com/documents/ip-blacklist'
            }
        }

        # Cache for threat indicators
        self.threat_cache = {
            'ips': {},  # ip -> ThreatIndicator
            'domains': {},  # domain -> ThreatIndicator
            'hashes': {},  # hash -> ThreatIndicator
            'urls': {}  # url -> ThreatIndicator
        }

        # Geo-threat mapping
        self.geo_threats = defaultdict(lambda: GeoThreat(
            country="Unknown", country_code="XX", latitude=0, longitude=0,
            threat_count=0, threat_types=[], risk_score=0.0
        ))

        # Statistics
        self.feed_stats = defaultdict(lambda: {
            'last_update': None,
            'indicators_count': 0,
            'success_rate': 0.0,
            'avg_response_time': 0.0
        })

        # Active threats tracking
        self.active_threats = deque(maxlen=1000)
        self.threat_correlations = deque(maxlen=500)

        # Update intervals
        self.update_intervals = {
            'high_priority': timedelta(minutes=15),
            'medium_priority': timedelta(hours=1),
            'low_priority': timedelta(hours=6)
        }

        # API keys (would be loaded from config)
        self.api_keys = {
            'otx': 'your_otx_api_key',
            'virustotal': 'your_vt_api_key',
            'shodan': 'your_shodan_api_key'
        }

        self.is_active = True

    async def initialize(self):
        """Initialize threat intelligence engine"""
        logger.info("🧠 Initializing Threat Intelligence Engine...")

        # Load cached indicators from database
        await self._load_cached_indicators()

        # Initialize geo-location service
        await self._initialize_geolocation()

        # Perform initial feed update
        await self._initial_feed_update()

        logger.info("✅ Threat Intelligence Engine initialized")

    async def _load_cached_indicators(self):
        """Load cached threat indicators from database"""
        try:
            cached_indicators = await self.db_manager.get_threat_indicators()

            for indicator in cached_indicators:
                ioc_type = indicator['ioc_type']
                if ioc_type in self.threat_cache:
                    self.threat_cache[ioc_type][indicator['value']] = ThreatIndicator(**indicator)

            logger.info(f"📥 Loaded {len(cached_indicators)} cached threat indicators")
        except Exception as e:
            logger.warning(f"Could not load cached indicators: {e}")

    async def _initialize_geolocation(self):
        """Initialize IP geolocation service"""
        # In production, this would use MaxMind GeoIP2 or similar
        logger.info("🌍 Geolocation service initialized")

    async def _initial_feed_update(self):
        """Perform initial threat feed update"""
        logger.info("🔄 Performing initial threat feed update...")

        # Update high-priority feeds first
        await self._update_abuse_ch_feeds()
        await self._update_otx_feeds()

        logger.info("✅ Initial threat feed update completed")

    async def update_feeds(self):
        """Main feed update loop"""
        logger.info("🔄 Starting threat feed update loop...")

        while self.is_active:
            try:
                # Update different feeds based on priority
                await self._update_high_priority_feeds()
                await asyncio.sleep(900)  # 15 minutes

                await self._update_medium_priority_feeds()
                await asyncio.sleep(3600)  # 1 hour

                await self._update_low_priority_feeds()
                await asyncio.sleep(21600)  # 6 hours

            except Exception as e:
                logger.error(f"Error in feed update loop: {e}")
                await asyncio.sleep(300)  # Wait 5 minutes on error

    async def _update_high_priority_feeds(self):
        """Update high-priority threat feeds"""
        await self._update_abuse_ch_feeds()
        await self._update_emerging_threats()

    async def _update_medium_priority_feeds(self):
        """Update medium-priority threat feeds"""
        await self._update_otx_feeds()
        await self._update_talos_feeds()

    async def _update_low_priority_feeds(self):
        """Update low-priority threat feeds"""
        await self._update_custom_feeds()
        await self._cleanup_old_indicators()

    async def _update_abuse_ch_feeds(self):
        """Update Abuse.ch threat feeds"""
        logger.info("📡 Updating Abuse.ch feeds...")

        try:
            async with aiohttp.ClientSession() as session:
                # Malware Bazaar
                await self._fetch_malware_bazaar(session)

                # Feodo Tracker (Botnet C2)
                await self._fetch_feodo_tracker(session)

                # URLhaus
                await self._fetch_urlhaus(session)

            self.feed_stats['abuse_ch']['last_update'] = datetime.now()
            logger.info("✅ Abuse.ch feeds updated successfully")

        except Exception as e:
            logger.error(f"❌ Error updating Abuse.ch feeds: {e}")

    async def _fetch_malware_bazaar(self, session):
        """Fetch malware samples from Malware Bazaar"""
        url = self.threat_feeds['abuse_ch']['malware_bazaar']

        try:
            async with session.get(url, timeout=30) as response:
                if response.status == 200:
                    data = await response.json()

                    for item in data.get('data', []):
                        # Create threat indicator for malware hash
                        indicator = ThreatIndicator(
                            ioc_type='hash',
                            value=item.get('sha256_hash', ''),
                            threat_type='malware',
                            confidence=0.9,
                            source='abuse_ch_malware_bazaar',
                            first_seen=datetime.fromisoformat(item.get('first_seen', datetime.now().isoformat())),
                            last_seen=datetime.now(),
                            description=f"Malware family: {item.get('malware', 'Unknown')}",
                            tags=item.get('tags', [])
                        )

                        self.threat_cache['hashes'][indicator.value] = indicator
                        await self.db_manager.store_threat_indicator(indicator)

        except Exception as e:
            logger.error(f"Error fetching Malware Bazaar: {e}")

    async def _fetch_feodo_tracker(self, session):
        """Fetch botnet C2 IPs from Feodo Tracker"""
        url = self.threat_feeds['abuse_ch']['feodo_tracker']

        try:
            async with session.get(url, timeout=30) as response:
                if response.status == 200:
                    data = await response.json()

                    for item in data:
                        ip_address = item.get('ip_address')
                        if not ip_address:
                            continue

                        indicator = ThreatIndicator(
                            ioc_type='ip',
                            value=ip_address,
                            threat_type='c2',
                            confidence=0.95,
                            source='abuse_ch_feodo_tracker',
                            first_seen=datetime.fromisoformat(item.get('first_seen', datetime.now().isoformat())),
                            last_seen=datetime.fromisoformat(item.get('last_seen', datetime.now().isoformat())),
                            description=f"Botnet C2 - Malware: {item.get('malware', 'Unknown')}",
                            tags=['botnet', 'c2', item.get('malware', '').lower()]
                        )

                        self.threat_cache['ips'][ip_address] = indicator
                        await self.db_manager.store_threat_indicator(indicator)

                        # Update geo-threat mapping
                        await self._update_geo_threat(ip_address, 'c2')

        except Exception as e:
            logger.error(f"Error fetching Feodo Tracker: {e}")

    async def _fetch_urlhaus(self, session):
        """Fetch malicious URLs from URLhaus"""
        url = self.threat_feeds['abuse_ch']['urlhaus']

        try:
            async with session.get(url, timeout=30) as response:
                if response.status == 200:
                    data = await response.json()

                    for item in data.get('urls', []):
                        url_value = item.get('url')
                        if not url_value:
                            continue

                        indicator = ThreatIndicator(
                            ioc_type='url',
                            value=url_value,
                            threat_type='malware_distribution',
                            confidence=0.85,
                            source='abuse_ch_urlhaus',
                            first_seen=datetime.fromisoformat(item.get('date_added', datetime.now().isoformat())),
                            last_seen=datetime.now(),
                            description=f"Malicious URL - Status: {item.get('url_status', 'Unknown')}",
                            tags=item.get('tags', [])
                        )

                        self.threat_cache['urls'][url_value] = indicator
                        await self.db_manager.store_threat_indicator(indicator)

        except Exception as e:
            logger.error(f"Error fetching URLhaus: {e}")

    async def _update_otx_feeds(self):
        """Update AlienVault OTX feeds"""
        logger.info("📡 Updating OTX feeds...")

        # Placeholder for OTX API integration
        # Would require API key and proper authentication

        self.feed_stats['otx']['last_update'] = datetime.now()

    async def _update_talos_feeds(self):
        """Update Cisco Talos feeds"""
        logger.info("📡 Updating Talos feeds...")

        # Placeholder for Talos integration

        self.feed_stats['talos']['last_update'] = datetime.now()

    async def _update_emerging_threats(self):
        """Update emerging threat indicators"""
        # Custom logic for emerging threats
        pass

    async def _update_custom_feeds(self):
        """Update custom threat feeds"""
        # Custom feed integration
        pass

    async def _cleanup_old_indicators(self):
        """Clean up old threat indicators"""
        cutoff_date = datetime.now() - timedelta(days=30)

        for cache_type in self.threat_cache:
            expired_indicators = [
                key for key, indicator in self.threat_cache[cache_type].items()
                if indicator.last_seen < cutoff_date
            ]

            for key in expired_indicators:
                del self.threat_cache[cache_type][key]

    logger.info("🧹 Cleaned up old threat indicators")

    async def _update_geo_threat(self, ip_address: str, threat_type: str):
        """Update geo-threat mapping for an IP"""
        try:
            # Get geo-location for IP (placeholder)
            geo_info = await self._get_ip_geolocation(ip_address)

            if geo_info:
                country = geo_info.get('country', 'Unknown')
                geo_threat = self.geo_threats[country]

                geo_threat.country = country
                geo_threat.country_code = geo_info.get('country_code', 'XX')
                geo_threat.latitude = geo_info.get('latitude', 0)
                geo_threat.longitude = geo_info.get('longitude', 0)
                geo_threat.threat_count += 1

                if threat_type not in geo_threat.threat_types:
                    geo_threat.threat_types.append(threat_type)

                # Calculate risk score based on threat density
                geo_threat.risk_score = min(geo_threat.threat_count / 100.0, 1.0)

        except Exception as e:
            logger.error(f"Error updating geo-threat for {ip_address}: {e}")

    async def _get_ip_geolocation(self, ip_address: str) -> Optional[Dict]:
        """Get geolocation information for IP address"""
        # Placeholder for actual GeoIP lookup
        # In production, would use MaxMind, IPStack, or similar service

        # Mock data for demonstration
        mock_locations = {
            '192.168.1.1': {'country': 'United States', 'country_code': 'US', 'latitude': 39.0, 'longitude': -77.0},
            '10.0.0.1': {'country': 'Private', 'country_code': 'XX', 'latitude': 0, 'longitude': 0}
        }

        return mock_locations.get(ip_address, {'country': 'Unknown', 'country_code': 'XX', 'latitude': 0, 'longitude': 0})

    async def check_indicator(self, ioc_type: str, value: str) -> Optional[ThreatIndicator]:
        """Check if an indicator is in threat feeds"""
        cache = self.threat_cache.get(ioc_type, {})
        return cache.get(value)

    async def check_ip_reputation(self, ip_address: str) -> Dict:
        """Check IP reputation against multiple sources"""
        threat_indicator = await self.check_indicator('ip', ip_address)

        reputation = {
            'ip': ip_address,
            'is_malicious': False,
            'confidence': 0.0,
            'threat_types': [],
            'sources': [],
            'risk_score': 0.0,
            'geo_location': await self._get_ip_geolocation(ip_address)
        }

        if threat_indicator:
            reputation.update({
                'is_malicious': True,
                'confidence': threat_indicator.confidence,
                'threat_types': [threat_indicator.threat_type],
                'sources': [threat_indicator.source],
                'risk_score': threat_indicator.confidence,
                'description': threat_indicator.description,
                'tags': threat_indicator.tags
            })

        return reputation

    async def correlate_threats(self, packet_anomaly: Dict, geo_location: Dict, threat_intel: Dict) -> Dict:
        """Correlate multiple threat signals"""
        correlation = {
            'timestamp': datetime.now(),
            'correlation_id': hashlib.md5(f"{packet_anomaly}{geo_location}{threat_intel}".encode()).hexdigest()[:8],
            'risk_score': 0.0,
            'confidence': 0.0,
            'threat_level': 'low',
            'recommended_actions': [],
            'components': {
                'packet_anomaly': packet_anomaly,
                'geo_location': geo_location,
                'threat_intel': threat_intel
            }
        }

        # Calculate composite risk score
        packet_score = packet_anomaly.get('score', 0.0) * 0.4
        geo_score = geo_location.get('risk_factor', 0.0) * 0.3
        intel_score = threat_intel.get('ioc_match', 0.0) * 0.3

        correlation['risk_score'] = packet_score + geo_score + intel_score
        correlation['confidence'] = min((packet_score + geo_score + intel_score) / 3.0, 1.0)

        # Determine threat level
        if correlation['risk_score'] > 0.8:
            correlation['threat_level'] = 'critical'
            correlation['recommended_actions'] = ['block_ip', 'isolate_host', 'alert_soc']
        elif correlation['risk_score'] > 0.6:
            correlation['threat_level'] = 'high'
            correlation['recommended_actions'] = ['monitor_closely', 'rate_limit', 'alert_admin']
        elif correlation['risk_score'] > 0.3:
            correlation['threat_level'] = 'medium'
            correlation['recommended_actions'] = ['log_event', 'increase_monitoring']
        else:
            correlation['threat_level'] = 'low'
            correlation['recommended_actions'] = ['log_event']

        # Store correlation
        self.threat_correlations.append(correlation)

        return correlation

    def is_active(self) -> bool:
        """Check if threat intelligence is active"""
        return self.is_active

    async def get_threat_stats(self) -> Dict:
        """Get threat intelligence statistics"""
        total_indicators = sum(len(cache) for cache in self.threat_cache.values())

        return {
            'total_indicators': total_indicators,
            'ips': len(self.threat_cache['ips']),
            'domains': len(self.threat_cache['domains']),
            'hashes': len(self.threat_cache['hashes']),
            'urls': len(self.threat_cache['urls']),
            'active_threats': len(self.active_threats),
            'geo_threats': len(self.geo_threats),
            'feed_status': dict(self.feed_stats)
        }

    async def get_active_threats(self) -> List[Dict]:
        """Get currently active threats"""
        return [
            {
                'timestamp': threat.timestamp.isoformat(),
                'threat_type': threat.threat_type,
                'value': threat.value,
                'confidence': threat.confidence,
                'source': threat.source,
                'description': threat.description
            }
            for threat in list(self.active_threats)
        ]

    async def get_geo_threats(self) -> Dict:
        """Get geo-threat mapping data"""
        geo_data = {
            'threats': [],
            'total_countries': len(self.geo_threats),
            'highest_risk_countries': []
        }

        # Convert geo-threats to list format
        for country, threat_info in self.geo_threats.items():
            if threat_info.threat_count > 0:
                geo_data['threats'].append({
                    'country': country,
                    'country_code': threat_info.country_code,
                    'latitude': threat_info.latitude,
                    'longitude': threat_info.longitude,
                    'threat_count': threat_info.threat_count,
                    'threat_types': threat_info.threat_types,
                    'risk_score': threat_info.risk_score
                })

        # Sort by risk score
        geo_data['threats'].sort(key=lambda x: x['risk_score'], reverse=True)
        geo_data['highest_risk_countries'] = geo_data['threats'][:10]

        return geo_data

    async def get_recent_threats(self, limit: int = 10) -> List[Dict]:
        """Get recent threat indicators"""
        recent = []

        for cache_type, cache in self.threat_cache.items():
            for value, indicator in cache.items():
                recent.append({
                    'type': cache_type,
                    'value': value,
                    'threat_type': indicator.threat_type,
                    'confidence': indicator.confidence,
                    'source': indicator.source,
                    'last_seen': indicator.last_seen.isoformat()
                })

        # Sort by last_seen and return most recent
        recent.sort(key=lambda x: x['last_seen'], reverse=True)
        return recent[:limit]

    async def get_risk_score(self) -> float:
        """Get current threat intelligence risk score"""
        if not self.active_threats:
            return 0.0

        # Calculate average confidence of active threats
        avg_confidence = sum(t.confidence for t in self.active_threats) / len(self.active_threats)

        # Weight by number of active threats
        threat_density = min(len(self.active_threats) / 100.0, 1.0)

        return (avg_confidence * 0.7) + (threat_density * 0.3)
