# Automated Response Engine
# Automated Response Engine
# NetGuard AI - Intelligent Threat Response System

import asyncio
import logging
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum
import platform

logger = logging.getLogger(__name__)


class ResponseAction(Enum):
    BLOCK_IP = "block_ip"
    RATE_LIMIT = "rate_limit"
    ISOLATE_HOST = "isolate_host"
    NOTIFY_ADMIN = "notify_admin"
    LOG_EVENT = "log_event"
    QUARANTINE = "quarantine"
    RESET_CONNECTION = "reset_connection"
    UPDATE_FIREWALL = "update_firewall"
    ALERT_SOC = "alert_soc"


class ResponseStatus(Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ThreatLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class ResponseRule:
    rule_id: str
    name: str
    description: str
    trigger_conditions: Dict
    actions: List[ResponseAction]
    priority: int
    enabled: bool = True
    auto_execute: bool = False
    require_approval: bool = True
    cooldown_period: timedelta = field(default_factory=lambda: timedelta(minutes=5))
    max_executions_per_hour: int = 10


@dataclass
class ThreatResponse:
    response_id: str
    timestamp: datetime
    threat_data: Dict
    rule_id: str
    actions: List[ResponseAction]
    status: ResponseStatus
    execution_log: List[Dict] = field(default_factory=list)
    success_rate: float = 0.0
    completion_time: Optional[datetime] = None
    error_message: Optional[str] = None


class ThreatAssessment:
    def __init__(self, risk_score: float, recommended_actions: List[ResponseAction]):
        self.risk_score = risk_score
        self.recommended_actions = recommended_actions
        self.threat_level = self._calculate_threat_level(risk_score)
        self.confidence = min(risk_score, 1.0)
        self.timestamp = datetime.now()

    def _calculate_threat_level(self, risk_score: float) -> ThreatLevel:
        if risk_score >= 0.8:
            return ThreatLevel.CRITICAL
        elif risk_score >= 0.6:
            return ThreatLevel.HIGH
        elif risk_score >= 0.3:
            return ThreatLevel.MEDIUM
        else:
            return ThreatLevel.LOW


class AutoResponse:
    def __init__(self, db_manager):
        self.db_manager = db_manager

        # Response tracking
        self.active_responses: Dict[str, ThreatResponse] = {}
        self.response_history = []
        self.blocked_ips = set()
        self.rate_limited_ips = {}

        # Response rules
        self.response_rules: Dict[str, ResponseRule] = {}

        # Execution statistics
        self.execution_stats = {
            'total_responses': 0,
            'successful_responses': 0,
            'failed_responses': 0,
            'average_response_time': 0.0,
            'actions_executed': {},
            'last_execution': None
        }

        # Configuration
        self.max_concurrent_responses = 10
        self.response_timeout = timedelta(minutes=5)
        self.approval_required_threshold = 0.7

        # Integration points (would be configured based on environment)
        self.integrations = {
            'firewall': {'enabled': True, 'type': 'windows_firewall'},
            'siem': {'enabled': False, 'endpoint': 'https://siem.company.com/api'},
            'email': {'enabled': True, 'smtp_server': 'smtp.company.com'},
            'slack': {'enabled': False, 'webhook_url': ''},
            'ticketing': {'enabled': False, 'api_key': ''}
        }

        self.is_active = True

        # Initialize default rules
        self._initialize_default_rules()

    def _initialize_default_rules(self):
        """Initialize default response rules"""

        # Critical threat rule
        self.response_rules['critical_threat'] = ResponseRule(
            rule_id='critical_threat',
            name='Critical Threat Response',
            description='Immediate response to critical threats',
            trigger_conditions={'risk_score': {'min': 0.9}, 'confidence': {'min': 0.8}},
            actions=[ResponseAction.BLOCK_IP, ResponseAction.ISOLATE_HOST, ResponseAction.ALERT_SOC],
            priority=1,
            auto_execute=True,
            require_approval=False,
            cooldown_period=timedelta(minutes=1),
            max_executions_per_hour=5
        )

        # High threat rule
        self.response_rules['high_threat'] = ResponseRule(
            rule_id='high_threat',
            name='High Threat Response',
            description='Response to high-severity threats',
            trigger_conditions={'risk_score': {'min': 0.7}, 'confidence': {'min': 0.6}},
            actions=[ResponseAction.RATE_LIMIT, ResponseAction.NOTIFY_ADMIN, ResponseAction.LOG_EVENT],
            priority=2,
            auto_execute=True,
            require_approval=False,
            cooldown_period=timedelta(minutes=5),
            max_executions_per_hour=10
        )

        # Medium threat rule
        self.response_rules['medium_threat'] = ResponseRule(
            rule_id='medium_threat',
            name='Medium Threat Response',
            description='Response to medium-severity threats',
            trigger_conditions={'risk_score': {'min': 0.4}, 'confidence': {'min': 0.5}},
            actions=[ResponseAction.LOG_EVENT, ResponseAction.NOTIFY_ADMIN],
            priority=3,
            auto_execute=True,
            require_approval=False,
            cooldown_period=timedelta(minutes=15),
            max_executions_per_hour=20
        )

        # Behavioral anomaly rule
        self.response_rules['behavior_anomaly'] = ResponseRule(
            rule_id='behavior_anomaly',
            name='Behavioral Anomaly Response',
            description='Response to behavioral anomalies',
            trigger_conditions={'anomaly_type': 'behavioral', 'severity': 'high'},
            actions=[ResponseAction.RATE_LIMIT, ResponseAction.LOG_EVENT],
            priority=4,
            auto_execute=True,
            require_approval=False,
            cooldown_period=timedelta(minutes=10),
            max_executions_per_hour=15
        )

        logger.info("📋 Initialized %d default response rules", len(self.response_rules))

    async def handle_anomaly(self, anomaly_data: dict):
        """
        Handle detected anomaly and trigger appropriate response.
        This is the main entry point for automated threat response.
        
        Workflow:
        1. Classify threat based on anomaly score
        2. Determine appropriate response action
        3. Create and execute response
        4. Log all actions
        """
        try:
            source_ip = anomaly_data.get('source_ip', 'Unknown')
            score = anomaly_data.get('score', 0.0)
            protocol = anomaly_data.get('protocol', 'Unknown')
            reasons = anomaly_data.get('reasons', [])
            
            logger.info(
                "🔍 CLASSIFICATION | Evaluating anomaly - IP: %s | Score: %.3f | Protocol: %s",
                source_ip, score, protocol
            )
            
            # Step 1: Classify threat level based on score
            if score >= 0.8:
                threat_level = ThreatLevel.CRITICAL
                action = ResponseAction.BLOCK_IP
                logger.critical(
                    "🚨 CRITICAL THREAT | IP: %s | Score: %.3f | Action: BLOCK",
                    source_ip, score
                )
            elif score >= 0.6:
                threat_level = ThreatLevel.HIGH
                action = ResponseAction.RATE_LIMIT
                logger.warning(
                    "⚠️ HIGH THREAT | IP: %s | Score: %.3f | Action: RATE_LIMIT",
                    source_ip, score
                )
            elif score >= 0.4:
                threat_level = ThreatLevel.MEDIUM
                action = ResponseAction.ALERT_SOC
                logger.info(
                    "ℹ️ MEDIUM THREAT | IP: %s | Score: %.3f | Action: ALERT_SOC",
                    source_ip, score
                )
            else:
                # Below threshold for automated response - just log
                threat_level = ThreatLevel.LOW
                action = ResponseAction.LOG_EVENT
                logger.debug(
                    "📊 LOW THREAT | IP: %s | Score: %.3f | Action: LOG_ONLY",
                    source_ip, score
                )
                # For low threats, still log but don't execute blocking actions
                # We'll just record it for audit purposes
            
            # Step 2: Create response description
            description = f"Anomaly detected: Score={score:.3f}, Protocol={protocol}"
            if reasons:
                description += f", Reasons: {', '.join(reasons[:3])}"
            
            # Step 3: Create threat response
            response_id = f"resp_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{source_ip.replace('.', '_')}"
            timestamp = datetime.now()
            
            # Build threat data dictionary
            threat_data = {
                'source_ip': source_ip,
                'score': score,
                'protocol': protocol,
                'threat_level': threat_level.value,
                'reasons': reasons,
                'timestamp': timestamp.isoformat()
            }
            
            response = ThreatResponse(
                response_id=response_id,
                timestamp=timestamp,
                threat_data=threat_data,
                rule_id=f"auto_{threat_level.value}",
                actions=[action],
                status=ResponseStatus.PENDING
            )
            
            # Store in active responses
            self.active_responses[response_id] = response
            
            logger.info(
                "📝 RESPONSE CREATED | ID: %s | Action: %s | Target: %s",
                response_id, action.value, source_ip
            )
            
            # Step 4: Execute response
            response.status = ResponseStatus.EXECUTING
            execution_result = await self._execute_action(action, source_ip)
            
            if execution_result:
                response.status = ResponseStatus.COMPLETED
                response.completion_time = datetime.now()
                response.success_rate = 1.0
                logger.info(
                    "✅ ACTION EXECUTED | %s successfully applied to %s",
                    action.value, source_ip
                )
            else:
                response.status = ResponseStatus.FAILED
                response.success_rate = 0.0
                response.error_message = f"Failed to execute {action.value}"
                logger.error(
                    "❌ ACTION FAILED | %s could not be applied to %s",
                    action.value, source_ip
                )
            
            # Step 5: Log to history
            self.response_history.append({
                'id': response_id,
                'timestamp': response.timestamp.isoformat(),
                'threat_level': threat_level.value,
                'target_ip': source_ip,
                'action': action.value,
                'status': response.status.value,
                'score': score,
                'protocol': protocol
            })
            
            # Keep only last 100 responses
            if len(self.response_history) > 100:
                self.response_history = self.response_history[-100:]
            
            logger.info(
                "📊 RESPONSE LOGGED | Total responses in history: %d",
                len(self.response_history)
            )
            
            return response
            
        except Exception as e:
            logger.error(f"❌ Error handling anomaly: {e}", exc_info=True)
            return None

    async def correlate_threats(self, packet_anomaly: Dict, geo_location: Dict, threat_intel: Dict) -> ThreatAssessment:
        """Correlate multiple signals and determine response"""

        # Extract risk components
        packet_score = packet_anomaly.get('score', 0.0)
        geo_risk = geo_location.get('risk_factor', 0.0)
        intel_match = threat_intel.get('ioc_match', 0.0)

        # Calculate weighted risk score
        risk_score = (
            packet_score * 0.4 +
            geo_risk * 0.3 +
            intel_match * 0.3
        )

        # Determine recommended actions based on risk level and context
        recommended_actions = self._determine_actions(risk_score, packet_anomaly, geo_location, threat_intel)

        # Create threat assessment
        assessment = ThreatAssessment(risk_score, recommended_actions)

        logger.info("🎯 Threat correlation: Risk=%.3f, Level=%s", risk_score, assessment.threat_level.value)

        return assessment

    def _determine_actions(
        self,
        risk_score: float,
        packet_anomaly: Dict,
        geo_location: Dict,
        threat_intel: Dict,
    ) -> List[ResponseAction]:
        """Determine appropriate response actions based on threat context"""
        actions = []

        # Base actions by risk level
        if risk_score >= 0.9:
            actions.extend([ResponseAction.BLOCK_IP, ResponseAction.ISOLATE_HOST, ResponseAction.ALERT_SOC])
        elif risk_score >= 0.7:
            actions.extend([ResponseAction.RATE_LIMIT, ResponseAction.NOTIFY_ADMIN])
        elif risk_score >= 0.4:
            actions.extend([ResponseAction.LOG_EVENT, ResponseAction.NOTIFY_ADMIN])
        else:
            actions.append(ResponseAction.LOG_EVENT)

        # Context-specific actions
        if threat_intel.get('ioc_match', 0) > 0.8:
            actions.append(ResponseAction.UPDATE_FIREWALL)

        if geo_location.get('high_risk_country', False):
            actions.append(ResponseAction.RATE_LIMIT)

        if packet_anomaly.get('suspicious_port', False):
            actions.append(ResponseAction.RESET_CONNECTION)

        # Remove duplicates while preserving order
        seen = set()
        unique_actions = []
        for action in actions:
            if action not in seen:
                seen.add(action)
                unique_actions.append(action)

        return unique_actions

    async def handle_critical_threat(self, threat: Dict) -> ThreatResponse:
        """Handle critical threat with immediate response"""

        threat_data = {
            'source_ip': threat.get('src_ip'),
            'destination_ip': threat.get('dst_ip'),
            'protocol': threat.get('protocol'),
            'confidence': threat.get('confidence', 0.0),
            'threat_type': threat.get('threat_type', 'unknown'),
            'timestamp': datetime.now().isoformat()
        }

        # Check if this threat meets critical response criteria
        if threat_data['confidence'] > 0.95:
            # Execute immediate response actions
            actions = [ResponseAction.BLOCK_IP, ResponseAction.ISOLATE_HOST, ResponseAction.ALERT_SOC]

            # Create response
            response = await self._create_response(threat_data, 'critical_threat', actions)

            # Execute immediately for critical threats
            if response:
                await self._execute_response(response)

            return response

        return None

    async def evaluate_and_respond(
        self,
        threat_assessment: ThreatAssessment,
        threat_data: Dict,
    ) -> Optional[ThreatResponse]:
        """Evaluate threat and determine if response is needed"""

        # Find matching rule
        matching_rule = self._find_matching_rule(threat_assessment, threat_data)

        if not matching_rule:
            logger.debug("No matching rule found for threat assessment")
            return None

        # Check rate limiting
        if not self._check_rate_limits(matching_rule):
            logger.warning(f"Rate limit exceeded for rule {matching_rule.rule_id}")
            return None

        # Create response
        response = await self._create_response(threat_data, matching_rule.rule_id, matching_rule.actions)

        if not response:
            return None

        # Execute if auto-execution is enabled and approval not required
        if matching_rule.auto_execute and not matching_rule.require_approval:
            await self._execute_response(response)
        elif matching_rule.require_approval:
            logger.info(f"⏳ Response {response.response_id} requires approval")
            # In production, this would trigger approval workflow

        return response

    def _find_matching_rule(self, assessment: ThreatAssessment, threat_data: Dict) -> Optional[ResponseRule]:
        """Find the best matching response rule"""
        matching_rules = []

        for rule in self.response_rules.values():
            if not rule.enabled:
                continue

            # Check trigger conditions
            if self._evaluate_conditions(rule.trigger_conditions, assessment, threat_data):
                matching_rules.append(rule)

        # Return highest priority rule
        if matching_rules:
            return min(matching_rules, key=lambda r: r.priority)

        return None

    def _evaluate_conditions(self, conditions: Dict, assessment: ThreatAssessment, threat_data: Dict) -> bool:
        """Evaluate if conditions are met for a rule"""

        # Check risk score conditions
        if 'risk_score' in conditions:
            risk_conditions = conditions['risk_score']
            if 'min' in risk_conditions and assessment.risk_score < risk_conditions['min']:
                return False
            if 'max' in risk_conditions and assessment.risk_score > risk_conditions['max']:
                return False

        # Check confidence conditions
        if 'confidence' in conditions:
            conf_conditions = conditions['confidence']
            if 'min' in conf_conditions and assessment.confidence < conf_conditions['min']:
                return False
            if 'max' in conf_conditions and assessment.confidence > conf_conditions['max']:
                return False

        # Check threat type conditions
        if 'threat_type' in conditions:
            required_type = conditions['threat_type']
            if threat_data.get('threat_type') != required_type:
                return False

        # Check anomaly type conditions
        if 'anomaly_type' in conditions:
            required_anomaly = conditions['anomaly_type']
            if threat_data.get('anomaly_type') != required_anomaly:
                return False

        return True

    def _check_rate_limits(self, rule: ResponseRule) -> bool:
        """Check if rule execution is within rate limits"""
        current_time = datetime.now()
        hour_ago = current_time - timedelta(hours=1)

        # Count executions in the last hour for this rule
        recent_executions = [
            r for r in self.response_history
            if r.rule_id == rule.rule_id and r.timestamp > hour_ago
        ]

        return len(recent_executions) < rule.max_executions_per_hour

    async def _create_response(
        self,
        threat_data: Dict,
        rule_id: str,
        actions: List[ResponseAction],
    ) -> Optional[ThreatResponse]:
        """Create a new threat response"""

        response_id = f"resp_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{len(self.active_responses)}"

        response = ThreatResponse(
            response_id=response_id,
            timestamp=datetime.now(),
            threat_data=threat_data,
            rule_id=rule_id,
            actions=actions,
            status=ResponseStatus.PENDING
        )

        self.active_responses[response_id] = response

        logger.info("📝 Created response %s with %d actions", response_id, len(actions))

        return response

    async def _execute_response(self, response: ThreatResponse):
        """Execute a threat response"""

        logger.info("🚀 Executing response %s", response.response_id)
        response.status = ResponseStatus.EXECUTING

        execution_start = datetime.now()
        successful_actions = 0

        try:
            for action in response.actions:
                try:
                    success = await self._execute_action(action, response.threat_data)

                    log_entry = {
                        'action': action.value,
                        'timestamp': datetime.now().isoformat(),
                        'success': success,
                        'details': "Action %s %s" % (action.value, 'succeeded' if success else 'failed')
                    }

                    response.execution_log.append(log_entry)

                    if success:
                        successful_actions += 1

                    # Update statistics
                    if action.value not in self.execution_stats['actions_executed']:
                        self.execution_stats['actions_executed'][action.value] = {'success': 0, 'failed': 0}

                    if success:
                        self.execution_stats['actions_executed'][action.value]['success'] += 1
                    else:
                        self.execution_stats['actions_executed'][action.value]['failed'] += 1

                except Exception as e:
                    logger.error("Error executing action %s: %s", action.value, e)
                    response.execution_log.append({
                        'action': action.value,
                        'timestamp': datetime.now().isoformat(),
                        'success': False,
                        'error': str(e),
                    })

            # Calculate success rate
            response.success_rate = successful_actions / len(response.actions) if response.actions else 0.0
            response.completion_time = datetime.now()
            response.status = ResponseStatus.COMPLETED if response.success_rate > 0.5 else ResponseStatus.FAILED

            # Update global statistics
            self.execution_stats['total_responses'] += 1
            if response.status == ResponseStatus.COMPLETED:
                self.execution_stats['successful_responses'] += 1
            else:
                self.execution_stats['failed_responses'] += 1

            execution_time = (response.completion_time - execution_start).total_seconds()
            total_responses = self.execution_stats['total_responses']
            prev_avg = self.execution_stats['average_response_time']
            if total_responses and total_responses > 0:
                self.execution_stats['average_response_time'] = (
                    (prev_avg * (total_responses - 1) + execution_time) / total_responses
                )
            else:
                self.execution_stats['average_response_time'] = execution_time
            self.execution_stats['last_execution'] = datetime.now().isoformat()

            logger.info(
                "✅ Response %s completed with %.1f%% success rate",
                response.response_id,
                response.success_rate * 100,
            )

        except Exception as e:
            response.status = ResponseStatus.FAILED
            response.error_message = str(e)
            response.completion_time = datetime.now()
            logger.error("❌ Response %s failed: %s", response.response_id, e)

        # Move to history
        self.response_history.append(response)
        if response.response_id in self.active_responses:
            del self.active_responses[response.response_id]

        # Store in database
        await self.db_manager.store_response(response)

    async def _execute_action(self, action: ResponseAction, threat_data: Dict) -> bool:
        """Execute a specific response action"""

        try:
            if action == ResponseAction.BLOCK_IP:
                return await self._block_ip(threat_data.get('source_ip'))

            elif action == ResponseAction.RATE_LIMIT:
                return await self._rate_limit_ip(threat_data.get('source_ip'))

            elif action == ResponseAction.ISOLATE_HOST:
                return await self._isolate_host(threat_data.get('source_ip'))

            elif action == ResponseAction.NOTIFY_ADMIN:
                return await self._notify_admin(threat_data)

            elif action == ResponseAction.LOG_EVENT:
                return await self._log_event(threat_data)

            elif action == ResponseAction.QUARANTINE:
                return await self._quarantine_host(threat_data.get('source_ip'))

            elif action == ResponseAction.RESET_CONNECTION:
                return await self._reset_connection(threat_data)

            elif action == ResponseAction.UPDATE_FIREWALL:
                return await self._update_firewall(threat_data)

            elif action == ResponseAction.ALERT_SOC:
                return await self._alert_soc(threat_data)

            else:
                logger.warning(f"Unknown action: {action}")
                return False

        except Exception as e:
            logger.error("Error executing %s: %s", action.value, e)
            return False

    async def _block_ip(self, ip_address: str) -> bool:
        """Block an IP address using firewall"""
        if not ip_address or ip_address == "Unknown":
            return False

        try:
            # Windows Firewall command
            if platform.system() == "Windows":
                cmd = (
                    'netsh advfirewall firewall add rule '
                    f'name="NetGuard_Block_{ip_address}" dir=in action=block '
                    f'remoteip={ip_address}'
                )
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await process.communicate()

                if process.returncode == 0:
                    self.blocked_ips.add(ip_address)
                    logger.info("🚫 Blocked IP %s", ip_address)
                    return True
                else:
                    logger.error("Failed to block IP %s: %s", ip_address, stderr.decode())
                    return False

            # Linux iptables command
            elif platform.system() == "Linux":
                cmd = f'iptables -A INPUT -s {ip_address} -j DROP'
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await process.communicate()

                if process.returncode == 0:
                    self.blocked_ips.add(ip_address)
                    logger.info("🚫 Blocked IP %s", ip_address)
                    return True
                logger.error("Failed to block IP %s: %s", ip_address, stderr.decode())
                return False

            else:
                logger.warning("Firewall blocking not implemented for %s", platform.system())
                return False

        except Exception as e:
            logger.error("Error blocking IP %s: %s", ip_address, e)
            return False

    async def _rate_limit_ip(self, ip_address: str) -> bool:
        """Rate limit an IP address"""
        if not ip_address or ip_address == "Unknown":
            return False

        # Simple rate limiting implementation
        self.rate_limited_ips[ip_address] = {
            'timestamp': datetime.now(),
            'max_connections': 10,
            'time_window': timedelta(minutes=5),
        }

        logger.info("⏱️ Rate limited IP %s", ip_address)
        return True

    async def _isolate_host(self, ip_address: str) -> bool:
        """Isolate a host from the network"""
        if not ip_address or ip_address == "Unknown":
            return False

        # This would integrate with network infrastructure
        # For now, we'll combine blocking with notification
        blocked = await self._block_ip(ip_address)
        notified = await self._notify_admin({'action': 'host_isolation', 'ip': ip_address})

        logger.info("🔒 Isolated host %s", ip_address)
        return blocked and notified

    async def _notify_admin(self, threat_data: Dict) -> bool:
        """Send notification to administrators"""
        try:
            # In production, this would send email, Slack message, etc.
            message = (
                "NetGuard AI Alert: %s threat detected from %s"
                % (threat_data.get('threat_type', 'Unknown'),
                   threat_data.get('source_ip', 'Unknown IP'))
            )

            logger.warning("📧 Admin notification: %s", message)

            # Here you would integrate with actual notification systems:
            # - Email (SMTP)
            # - Slack webhook
            # - Microsoft Teams
            # - SMS gateway
            # - Ticketing system

            return True

        except Exception as e:
            logger.error("Error sending admin notification: %s", e)
            return False

    async def _log_event(self, threat_data: Dict) -> bool:
        """Log security event"""
        try:
            # Store in database and/or SIEM
            event = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'security_threat',
                'threat_data': threat_data,
                'action': 'logged'
            }

            await self.db_manager.store_security_event(event)
            logger.info(
                "📝 Logged security event: %s",
                threat_data.get('threat_type', 'Unknown'),
            )

            return True

        except Exception as e:
            logger.error("Error logging event: %s", e)
            return False

    async def _quarantine_host(self, ip_address: str) -> bool:
        """Quarantine a host"""
        # Similar to isolation but might allow limited access
        return await self._isolate_host(ip_address)

    async def _reset_connection(self, threat_data: Dict) -> bool:
        """Reset network connection"""
        # This would send TCP RST packets or similar
        logger.info(
            "🔄 Reset connection for %s",
            threat_data.get('source_ip', 'Unknown'),
        )
        return True

    async def _update_firewall(self, threat_data: Dict) -> bool:
        """Update firewall rules"""
        ip_address = threat_data.get('source_ip')
        if ip_address:
            return await self._block_ip(ip_address)
        return False

    async def _alert_soc(self, threat_data: Dict) -> bool:
        """Alert Security Operations Center"""
        try:
            # High-priority alert to SOC
            # In production, integrate with SIEM/SOAR platforms
            # Log a concise SOC alert; full threat_data can be inspected in logs or SIEM
            logger.error(
                "🚨 SOC ALERT: Critical threat from %s; severity=high",
                threat_data.get('source_ip', 'Unknown')
            )

            return True

        except Exception as e:
            logger.error("Error alerting SOC: %s", e)
            return False

    async def block_threat(self, threat_data: Dict) -> bool:
        """External API to block a threat"""
        try:
            ip_address = threat_data.get('ip_address') or threat_data.get('source_ip')

            if not ip_address:
                return False

            success = await self._block_ip(ip_address)

            if success:
                # Log the manual block action
                await self._log_event({
                    'action': 'manual_block',
                    'source_ip': ip_address,
                    'threat_type': threat_data.get('threat_type', 'manual'),
                    'operator': threat_data.get('operator', 'system')
                })

            return success

        except Exception as e:
            logger.error("Error in manual threat blocking: %s", e)
            return False

    async def get_response_status(self, response_id: str) -> Optional[Dict]:
        """Get status of a response"""
        if response_id in self.active_responses:
            response = self.active_responses[response_id]
        else:
            # Look in history
            response = next((r for r in self.response_history if r.response_id == response_id), None)

        if not response:
            return None

        return {
            'response_id': response.response_id,
            'status': response.status.value,
            'timestamp': response.timestamp.isoformat(),
            'rule_id': response.rule_id,
            'actions': [a.value for a in response.actions],
            'success_rate': response.success_rate,
            'completion_time': response.completion_time.isoformat() if response.completion_time else None,
            'error_message': response.error_message,
            'execution_log': response.execution_log
        }

    async def get_statistics(self) -> Dict:
        """Get response engine statistics"""
        return {
            'execution_stats': self.execution_stats,
            'active_responses': len(self.active_responses),
            'total_rules': len(self.response_rules),
            'blocked_ips': len(self.blocked_ips),
            'rate_limited_ips': len(self.rate_limited_ips),
            'integrations_status': self.integrations
        }

    async def get_blocked_ips(self) -> List[str]:
        """Get list of currently blocked IPs"""
        return list(self.blocked_ips)

    async def get_recent_responses(self, limit: int = 10) -> List[Dict]:
        """
        Get recent automated responses for dashboard display.
        Returns most recent responses from history.
        """
        try:
            # Return last N responses from history (most recent first)
            recent = self.response_history[-limit:] if len(self.response_history) > limit else self.response_history
            return list(reversed(recent))  # Most recent first
        except Exception as e:
            logger.error(f"Error retrieving recent responses: {e}")
            return []

    async def unblock_ip(self, ip_address: str) -> bool:
        """Unblock an IP address"""
        try:
            if ip_address not in self.blocked_ips:
                return False

            # Remove firewall rule
            if platform.system() == "Windows":
                cmd = f'netsh advfirewall firewall delete rule name="NetGuard_Block_{ip_address}"'
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await process.communicate()

            elif platform.system() == "Linux":
                cmd = f'iptables -D INPUT -s {ip_address} -j DROP'
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await process.communicate()

            self.blocked_ips.discard(ip_address)
            logger.info("✅ Unblocked IP %s", ip_address)

            return True

        except Exception as e:
            logger.error("Error unblocking IP %s: %s", ip_address, e)
            return False
