"""
Integration Orchestrator
========================
Main control engine that ties together:
1. Network packet capture
2. Digital Twin simulation
3. Anomaly detection
4. Signature extraction
5. Firewall management
"""

import json
import time
import logging
import sys
import os
import threading
import math
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Dict, Optional, List, Set
from enum import Enum

from feature_extractor import FeatureExtractor
from realtime_anomaly_detector import RealTimeAnomalyDetector, AnomalyDetectionResult
from firewall_manager import FirewallManager, FirewallRule
from snort_integration import SnortRuleManager
from network_integration import NetworkSniffer, SimulatedNetworkSource, PacketEvent
from telemetry import TelemetryEvent, build_state_change
from state_manager import StateManager
from decision_engine import DecisionEngine
from physical_stage1 import NullStage1Connector

# Add paths to use existing modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'Anomaly Detection'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'Signature Extraction Module (SEM)'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'Digital Twin'))

# Import Digital Twin for emergency response
try:
    from physics_engine import PhysicsEngine
    DIGITAL_TWIN_AVAILABLE = True
except ImportError:
    DIGITAL_TWIN_AVAILABLE = False
    logger = logging.getLogger(__name__)
    logger.warning("Digital Twin not available - emergency responses disabled")

try:
    from FEATURES_ATTACK2_OPTIMIZED import ATTACK2_OPTIMIZED_FEATURES, SENSOR_FEATURES, NETWORK_FEATURES
    FEATURES_AVAILABLE = True
except ImportError:
    FEATURES_AVAILABLE = False
    ATTACK2_OPTIMIZED_FEATURES = []


# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class PipelineState(Enum):
    """Pipeline state enumeration."""
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    ERROR = "ERROR"


class IntegrationOrchestrator:
    """
    Main orchestration engine for integrated threat detection and response.
    
    Pipeline Flow:
    1. PacketCapture -> 2. FeatureExtraction -> 3. AnomalyDetection ->
    4. SignatureExtraction -> 5. FirewallResponse
    """
    
    def __init__(
        self,
        detector_model_path: Optional[str] = None,
        use_real_network: bool = False,
        firewall_enabled: bool = True,
        dry_run: bool = True,
        enable_digital_twin: bool = True,
        snort_rules_path: Optional[str] = None,
        snort_blocking: bool = False,
        snort_apply_command: Optional[str] = None,
        stage1_connector=None,
        stage1_sync_interval_seconds: Optional[float] = None,
        stage1_command_allowlist: Optional[Set[str]] = None,
        rule_deployer=None,
        use_actuator_support: bool = True,
        physics_params=None,
    ):
        """
        Initialize the orchestrator.
        
        Args:
            detector_model_path: Path to saved anomaly detection models
            use_real_network: True to sniff real network, False for simulation
            firewall_enabled: Enable firewall rule application
            dry_run: Don't actually apply firewall rules
            enable_digital_twin: Enable Digital Twin emergency response
            snort_rules_path: Write generated Snort rules to this path when set
            snort_blocking: Generate ``drop`` instead of ``alert`` rules
            snort_apply_command: Optional command to reload Snort; use {rules_file}
            stage1_command_allowlist: Twin actuator names accepted from Stage 1
            rule_deployer: Optional object with ``deploy(rules)`` (e.g.
                ``pfsense_deployer.PfSenseDeployer``). Rules generated for a
                confirmed anomaly are deployed in the background.
        """
        self.detector_model_path = detector_model_path
        self.use_real_network = use_real_network
        self.firewall_enabled = firewall_enabled
        self.dry_run = dry_run
        self.enable_digital_twin = enable_digital_twin
        self.stage1_connector = stage1_connector or NullStage1Connector()
        self._twin_lock = threading.RLock()
        self.stage1_sync_interval_seconds = stage1_sync_interval_seconds
        self.stage1_command_allowlist = set(stage1_command_allowlist or {
            'p101', 'mv101', 'p201', 'p203', 'mv201', 'p301'
        })
        self._stage1_stop = threading.Event()
        self._stage1_thread = None
        self._last_stage1_commands: Optional[Dict[str, int]] = None
        self.state_manager = StateManager()
        self.decision_engine = DecisionEngine()
        self.rule_deployer = rule_deployer
        self._deploy_threads: List[threading.Thread] = []
        self.deployment_history: List[Dict] = []
        self.snort_rule_manager = (
            SnortRuleManager(
                rules_path=snort_rules_path,
                blocking=snort_blocking,
                apply_command=snort_apply_command,
            )
            if snort_rules_path else None
        )
        
        # Initialize components
        self.feature_extractor = FeatureExtractor(window_seconds=5)
        self.anomaly_detector = RealTimeAnomalyDetector(
            model_path=detector_model_path,
            use_actuator_support=use_actuator_support,
        )
        self.firewall_manager = FirewallManager(
            use_iptables=False,  # Use database mode
            dry_run=dry_run
        )
        
        # Initialize Digital Twin if available
        self.digital_twin = None
        if enable_digital_twin and DIGITAL_TWIN_AVAILABLE:
            try:
                self.digital_twin = PhysicsEngine(physics_params)
                # Keep the validated State Manager authoritative from the
                # first Twin snapshot, not only after an emergency action.
                self.state_manager.transition(self.digital_twin.snapshot())
                logger.info("✓ Digital Twin initialized")
            except Exception as e:
                logger.warning(f"⚠ Failed to initialize Digital Twin: {e}")
        
        # Network source
        if use_real_network:
            self.network_source = NetworkSniffer(interface=None)  # Auto-detect
        else:
            self.network_source = SimulatedNetworkSource()
        
        # State tracking
        self.state = PipelineState.IDLE
        self.start_time = None
        self.stats = {
            'packets_processed': 0,
            'anomalies_detected': 0,
            'rules_applied': 0,
            'false_positives': 0,
            'true_positives': 0,
            'emergency_responses': 0
        }
        
        # Detection history
        self.detection_history: List[AnomalyDetectionResult] = []
        self.applied_rules: List[str] = []
        self.twin_states: List[Dict] = []  # Track twin state changes
        self.telemetry_events: List[TelemetryEvent] = []
        self.decision_history: List[Dict] = []
        self.enforcement_history: List[Dict] = []
        self._previous_process_state: Dict = {}
        self._window_packets: List[PacketEvent] = []
        
        logger.info("✓ Integration Orchestrator initialized")
    
    def start(self) -> None:
        """Start the orchestrator pipeline."""
        if self.state == PipelineState.RUNNING:
            logger.warning("Pipeline already running")
            return
        
        try:
            self.state = PipelineState.RUNNING
            self.start_time = datetime.now()
            
            # Start network source if using real network
            if self.use_real_network:
                self.network_source.register_callback(self._on_packet_received)
                self.network_source.start()
                logger.info("✓ Real network sniffer started")
            if self.stage1_sync_interval_seconds and self.stage1_sync_interval_seconds > 0:
                self._stage1_stop.clear()
                self._stage1_thread = threading.Thread(
                    target=self._stage1_sync_loop, daemon=True, name="stage1-sync"
                )
                self._stage1_thread.start()
            
            logger.info(f"✓ Pipeline started at {self.start_time}")
        
        except Exception as e:
            logger.error(f"✗ Failed to start pipeline: {e}")
            self.state = PipelineState.ERROR
            raise
    
    def stop(self) -> None:
        """Stop the orchestrator pipeline."""
        self.state = PipelineState.IDLE
        
        if self.use_real_network:
            self.network_source.stop()
        self._stage1_stop.set()
        if self._stage1_thread:
            self._stage1_thread.join(timeout=2)
            self._stage1_thread = None
        for thread in self._deploy_threads:
            thread.join(timeout=30)
        
        logger.info("✓ Pipeline stopped")
    
    def process_simulated_traffic(
        self,
        normal_count: int = 100,
        attack_count: int = 50,
        attack_type: str = 'exfiltration'
    ) -> Dict:
        """
        Process simulated network traffic for testing.
        
        Args:
            normal_count: Number of normal traffic packets to generate
            attack_count: Number of attack packets
            attack_type: 'exfiltration' or 'tampering'
            
        Returns:
            Summary of processing results
        """
        logger.info("Processing simulated traffic...")
        
        # Generate normal traffic
        normal_packets = self.network_source.generate_normal_traffic(normal_count)
        logger.info(f"Generated {len(normal_packets)} normal traffic packets")
        
        # Generate attack traffic
        attack_packets = self.network_source.generate_attack_traffic(
            count=attack_count,
            attack_type=attack_type
        )
        logger.info(f"Generated {len(attack_packets)} {attack_type} attack packets")
        
        # Process all packets
        results = {
            'normal_traffic': self._process_packet_batch(normal_packets),
            'attack_traffic': self._process_packet_batch(attack_packets)
        }
        
        return results
    
    def process_packet_batch(self, packets: List[PacketEvent],
                             intervention_context: Optional[Dict] = None,
                             new_packet_count: Optional[int] = None) -> Dict:
        """Public entry point: run telemetry -> (AD || SEM) -> decision for one batch.

        Used by front-ends that receive commands outside the packet sniffer
        (for example the UART command gateway). The returned summary contains
        ``decision`` (ALLOW/BLOCK); the latest detection is in
        ``detection_history[-1]``.
        """
        return self._process_packet_batch(packets, intervention_context, new_packet_count)

    def _process_packet_batch(self, packets: List[PacketEvent],
                              intervention_context: Optional[Dict] = None,
                              new_packet_count: Optional[int] = None) -> Dict:
        """
        Process a batch of packets.
        
        Args:
            packets: List of PacketEvent objects
            
        Returns:
            Processing summary
        """
        summary = {
            'packets_processed': 0,
            'anomalies_detected': 0,
            'detections': []
        }

        if not packets:
            return summary
        
        self.feature_extractor.reset_window()
        sensor_data = self._get_sensor_data(packets)
        
        # Add packets to feature extractor
        for packet in packets:
            self.feature_extractor.add_packet({
                'src_ip': packet.src_ip,
                'dst_ip': packet.dst_ip,
                'size': packet.size,
                'timestamp': packet.timestamp
            })
        summary['packets_processed'] = (len(packets) if new_packet_count is None
                                        else new_packet_count)
        
        # Extract features
        feature_vector = self.feature_extractor.build_feature_vector(sensor_data)
        self._drop_unobserved_sensors(feature_vector, sensor_data)
        feature_vector.update(self.state_manager.snapshot())
        feature_vector.update(self._command_features(packets))
        telemetry = self._build_telemetry_event(packets, feature_vector)
        
        # Run anomaly detection and SEM candidate extraction concurrently.
        # Enforcement is still decided only after both futures complete.
        with ThreadPoolExecutor(max_workers=2) as pool:
            detection_future = pool.submit(self.anomaly_detector.predict, feature_vector)
            # SEM summarizes the same batch. Only its current request may
            # receive a command-specific rule from this inline decision.
            signature_future = pool.submit(self._extract_candidate_signature, telemetry, packets)
            detection = detection_future.result()
            signature = signature_future.result()
        signature.update({
            'timestamp': detection.timestamp.isoformat(),
            'attack_type': detection.attack_type or 'UNKNOWN',
            'anomaly_score': detection.ensemble_score,
            'feature_deviations': getattr(detection, 'feature_deviations', {}),
        })
        self._attribute_process_novelty(signature)
        new_attributed_rule = False
        actionable = None
        if intervention_context is not None:
            alternative_score = intervention_context['alternative_score']
            known_blocked = intervention_context['known_blocked']
            threshold = getattr(detection, 'threshold', self.anomaly_detector.threshold)
            sensor_issues = intervention_context.get('sensor_issues', {})
            forecast_alarm = (intervention_context.get('forecast_score', 0) > threshold
                              and intervention_context.get('alternative_forecast_score', 1) <= threshold)
            overflow_risk = (intervention_context.get('forecast_spill_m3', 0) > 0
                             and intervention_context.get('alternative_forecast_spill_m3', 0) <= 0)
            model_crossing = (detection.is_anomaly and alternative_score is not None
                              and alternative_score <= threshold)
            new_attributed_rule = (not known_blocked and not sensor_issues
                                   and (model_crossing or forecast_alarm or overflow_risk))
            actionable = bool(new_attributed_rule or known_blocked or sensor_issues)
            if not new_attributed_rule:
                signature['modbus_commands'] = []
            signature['rule_attribution'] = (
                'sensor prediction residual exceeded; no command-specific rule'
                if sensor_issues else
                'predicted physical overflow caused by this actuator'
                if new_attributed_rule and overflow_risk else
                'forecast model threshold crossing caused by this actuator'
                if new_attributed_rule and forecast_alarm and not model_crossing else
                'model counterfactual crosses threshold for this actuator'
                if new_attributed_rule else
                'previously quarantined command; existing rule' if known_blocked else
                'no process anomaly; no command rule' if not detection.is_anomaly else
                'alternative actuator state is also anomalous; no command rule')
        else:
            self._suppress_rule_for_persistent_state_anomaly(signature, detection)
        telemetry.detection = detection.to_dict()
        telemetry.detection['threshold'] = getattr(detection, 'threshold', None)
        telemetry.detection['feature_deviations'] = signature['feature_deviations']
        telemetry.detection['rule_attribution'] = signature.get('rule_attribution')
        telemetry.detection['window_command_counts'] = signature.get('window_command_counts', [])
        if intervention_context is not None:
            telemetry.detection['alternative_score'] = alternative_score
            telemetry.detection['actionable_command'] = actionable
            for key in ('forecast_seconds', 'forecast_score', 'alternative_forecast_score',
                        'forecast_spill_m3', 'alternative_forecast_spill_m3', 'sensor_issues'):
                if key in intervention_context:
                    telemetry.detection[key] = intervention_context[key]
        logger.info('Final AD/SEM result: %s', json.dumps(signature))
        self.detection_history.append(detection)
        self._finalize_telemetry(telemetry, signature)
        decision = self.decision_engine.decide(detection, signature,
                                              actionable=actionable)
        self.decision_history.append({
            'decision': decision.decision.value,
            'reason': decision.reason,
            'timestamp': detection.timestamp.isoformat(),
        })
        summary['decision'] = decision.decision.value
        summary['new_attributed_rule'] = new_attributed_rule
        summary['detection'] = detection
        
        if detection.is_anomaly:
            summary['anomalies_detected'] += 1
            summary['detections'].append({
                'timestamp': detection.timestamp.isoformat(),
                'score': detection.ensemble_score,
                'attack_type': detection.attack_type,
                'confidence': detection.confidence
            })
            
            # Keep a persistent process alarm distinct from an attributable
            # command. The gateway handles Twin recovery after rollback.
            if intervention_context is None or new_attributed_rule:
                self._handle_anomaly(detection, packets, signature,
                                     trigger_twin_response=intervention_context is None)
        elif new_attributed_rule:
            # Forecast/safety attribution is separate from the current-state
            # ML verdict; preserve its score while exporting the observed command.
            self._handle_anomaly(detection, packets, signature, trigger_twin_response=False)
        
        # Update stats
        self.stats['packets_processed'] += summary['packets_processed']
        self.stats['anomalies_detected'] += summary['anomalies_detected']
        self.feature_extractor.reset_window()
        
        return summary
    
    def _on_packet_received(self, packet: PacketEvent) -> None:
        """Called when a packet is received from real network."""
        self._window_packets.append(packet)
        self.feature_extractor.add_packet({
            'src_ip': packet.src_ip,
            'dst_ip': packet.dst_ip,
            'size': packet.size,
            'timestamp': packet.timestamp
        })
        
        self.stats['packets_processed'] += 1
        
        # Check if window is complete
        window_info = self.feature_extractor.get_window_info()
        if window_info['elapsed_seconds'] >= self.feature_extractor.window_seconds:
            self._process_feature_window(self._window_packets)
    
    def _process_feature_window(self, packets: Optional[List[PacketEvent]] = None) -> None:
        """Process accumulated features for current window."""
        # Build model inputs from the Twin state and compatibility mapping.
        sensor_data = self._get_sensor_data(packets)
        
        # Extract features
        feature_vector = self.feature_extractor.build_feature_vector(sensor_data)
        self._drop_unobserved_sensors(feature_vector, sensor_data)
        feature_vector.update(self.state_manager.snapshot())
        feature_vector.update(self._command_features(packets))
        telemetry = self._build_telemetry_event(packets, feature_vector)
        
        with ThreadPoolExecutor(max_workers=2) as pool:
            detection_future = pool.submit(self.anomaly_detector.predict, feature_vector)
            signature_future = pool.submit(self._extract_candidate_signature, telemetry, packets)
            detection = detection_future.result()
            signature = signature_future.result()
        signature.update({
            'timestamp': detection.timestamp.isoformat(),
            'attack_type': detection.attack_type or 'UNKNOWN',
            'anomaly_score': detection.ensemble_score,
            'feature_deviations': getattr(detection, 'feature_deviations', {}),
        })
        self._attribute_process_novelty(signature)
        self._suppress_rule_for_persistent_state_anomaly(signature, detection)
        telemetry.detection = detection.to_dict()
        telemetry.detection['threshold'] = getattr(detection, 'threshold', None)
        telemetry.detection['feature_deviations'] = signature['feature_deviations']
        telemetry.detection['rule_attribution'] = signature.get('rule_attribution')
        logger.info('Final AD/SEM result: %s', json.dumps(signature))
        self.detection_history.append(detection)
        self._finalize_telemetry(telemetry, signature)
        decision = self.decision_engine.decide(detection, signature)
        self.decision_history.append({
            'decision': decision.decision.value,
            'reason': decision.reason,
            'timestamp': detection.timestamp.isoformat(),
        })
        
        if detection.is_anomaly:
            self.stats['anomalies_detected'] += 1
            logger.warning(
                f"🚨 ANOMALY DETECTED: Score={detection.ensemble_score:.2f}, "
                f"Type={detection.attack_type}"
            )
            
            # Extract signatures and apply rules
            self._handle_anomaly(detection, packets=packets, signature=signature)
        
        # Reset for next window
        self.feature_extractor.reset_window()
        self._window_packets = []

    def _get_sensor_data(
        self,
        packets: Optional[List[PacketEvent]] = None
    ) -> Dict[str, float]:
        """
        Build detector sensor inputs from the Twin's authoritative state.

        Only observed values with matching names are supplied. AIT/pressure
        features from other SWaT stages cannot be invented from tank levels.
        """
        twin_state = self.state_manager.snapshot()
        if not twin_state and self.digital_twin:
            twin_state = self.digital_twin.snapshot()
        return {name: value for name, value in twin_state.items()
                if name in [*SENSOR_FEATURES, 'P1_STATE']} if FEATURES_AVAILABLE else {}

    def _drop_unobserved_sensors(self, feature_vector: Dict, sensor_data: Dict) -> None:
        """Remove sensor values the Twin did not observe, unless the model needs them.

        Native (Stage 1) models must not see invented AIT/pressure values.
        The deployed 20-feature SWaT model has those columns in its input
        schema; for it the feature extractor's documented defaults are kept
        so the schema stays complete (CLAUDE.md: exact model input schema).
        """
        detector = self.anomaly_detector
        loaded = getattr(detector, 'scaler', None) is not None
        required = set(getattr(detector, 'FEATURE_ORDER', ()) or ()) if loaded else set()
        for name in [*(SENSOR_FEATURES if FEATURES_AVAILABLE else []), 'P1_STATE']:
            if name not in sensor_data and name not in required:
                feature_vector.pop(name, None)

    @staticmethod
    def _command_features(packets):
        features = {'modbus_function': 0, 'modbus_register': 0, 'modbus_value': 0}
        if packets:
            payload = getattr(packets[-1], 'modbus_payload', None)
            if payload and len(payload) == 12:
                features.update(modbus_function=payload[7],
                    modbus_register=int.from_bytes(payload[8:10], 'big'),
                    modbus_value=int.from_bytes(payload[10:12], 'big'))
        return features
    
    def _handle_anomaly(
        self,
        detection: AnomalyDetectionResult,
        packets: Optional[List[PacketEvent]] = None,
        signature: Optional[Dict] = None,
        trigger_twin_response: bool = True,
    ) -> None:
        """
        Handle detected anomaly by:
        1. Triggering Digital Twin emergency response
        2. Extracting signatures
        3. Applying firewall rules
        
        Args:
            detection: AnomalyDetectionResult object
            packets: Optional list of packets involved in anomaly
        """
        logger.warning(f"🚨 Handling anomaly: {detection.attack_type}")
        
        # STEP 1: Trigger Digital Twin Emergency Response
        if trigger_twin_response and self.digital_twin and self.enable_digital_twin:
            self._trigger_digital_twin_response(detection)
        
        # STEP 2: Extract signature from anomaly
        signature = signature or self._extract_attack_signature(detection, packets)
        
        # Export command-level Snort rules independently of the optional
        # local firewall manager.  This keeps Snort automation available even
        # when IP-based firewall rules are disabled.
        if self.snort_rule_manager:
            try:
                snort_result = self.snort_rule_manager.export_signature(signature)
                self.enforcement_history.append(snort_result)
                if snort_result['rules']:
                    logger.info("✓ Snort rules written to %s", snort_result['path'])
                    if self.rule_deployer:
                        self._deploy_rules_async(snort_result['rules'])
                else:
                    logger.info("No command signature; no Snort rule generated")
            except Exception as exc:
                self.enforcement_history.append({'applied': False, 'error': str(exc)})
                logger.error("Snort rule export failed: %s", exc)

        # STEP 3: Apply optional local firewall rules
        if self.firewall_enabled:
            rule_ids = self.firewall_manager.extract_rules_from_signature(signature)
            self.applied_rules.extend(rule_ids)
            self.stats['rules_applied'] += len(rule_ids)
            
            # Apply rules
            applied, errors = self.firewall_manager.apply_rules(rule_ids)
            
            if errors:
                logger.error(f"Firewall errors: {errors}")
            
            logger.info(f"✓ Applied {applied} firewall rules")
    
    def _deploy_rules_async(self, rules: List[str]) -> None:
        """Push rules for a confirmed anomaly to the IPS without blocking detection."""
        thread = threading.Thread(target=self._deploy_rules, args=(list(rules),), daemon=True)
        thread.start()
        self._deploy_threads = [t for t in self._deploy_threads if t.is_alive()] + [thread]

    def _deploy_rules(self, rules: List[str]) -> None:
        record = {'timestamp': datetime.now().isoformat(), 'rules': rules}
        try:
            active = self.rule_deployer.deploy(rules)
            record.update(status='deployed', active_rules=len(active))
            logger.warning("✓ IPS: %d rule(s) deployed; %d Capstone rule(s) active",
                           len(rules), len(active))
        except Exception as exc:
            record.update(status='failed', error=str(exc))
            logger.error("✗ IPS rule deployment failed: %s", exc)
        self.deployment_history.append(record)

    def _trigger_digital_twin_response(self, detection: AnomalyDetectionResult) -> None:
        """
        Trigger Digital Twin emergency response when anomaly detected.
        
        Emergency actions:
        - TRAFFIC attack: Stop all pumps, open drainage valves
        - TAMPERING attack: Stop affected processes, isolate system
        
        Args:
            detection: AnomalyDetectionResult object
        """
        logger.warning("🚨 TRIGGERING DIGITAL TWIN EMERGENCY RESPONSE")
        
        try:
            # Emergency control actions based on attack type
            if self.digital_twin.params.stage1_topology == 'swat_stage1':
                # Isolate Stage 1: MV101 is an inlet, never a drain.
                emergency_actions = {'p101': 0, 'p102': 0, 'mv101': 0}
            elif detection.attack_type == 'TRAFFIC':
                logger.warning("   Attack Type: TRAFFIC (Data Exfiltration)")
                logger.warning("   Action: Emergency shutdown (stop all pumps)")
                
                # Stop all pumps, open drainage
                emergency_actions = {
                    'p101': 0,      # Stop pump 1
                    'p203': 0,      # Stop dosing pump
                    'p201': 0,      # Stop pump 2
                    'p301': 0,      # Stop pump 3
                    'mv101': 1,     # Open valve 1 (drain)
                    'mv201': 1,     # Open valve 2 (drain)
                }
            
            elif detection.attack_type == 'TAMPERING':
                logger.warning("   Attack Type: TAMPERING (Sensor Manipulation)")
                logger.warning("   Action: Isolate affected processes")
                
                # Stop process 3 (often targeted), open isolation valves
                emergency_actions = {
                    'p301': 0,      # Stop pump 3
                    'mv201': 1,     # Open isolation valve
                }
            
            else:
                logger.warning("   Attack Type: UNKNOWN")
                logger.warning("   Action: Safe state (stop all pumps)")
                
                # Conservative: stop everything
                emergency_actions = {
                    'p101': 0,
                    'p201': 0,
                    'p203': 0,
                    'p301': 0,
                }
            
            # Apply emergency actions to Digital Twin
            self.digital_twin.apply_actions(emergency_actions)
            twin_state = self.digital_twin.step()
            self.state_manager.transition(twin_state)
            
            self.twin_states.append({
                'timestamp': datetime.now().isoformat(),
                'trigger': detection.attack_type,
                'actions': emergency_actions,
                'resulting_state': twin_state
            })
            
            self.stats['emergency_responses'] += 1
            
            logger.info(f"   ✓ Twin state updated:")
            for sensor in ('LIT101', 'LIT201', 'LIT301'):
                if sensor in twin_state:
                    logger.info('     %s=%.1f', sensor, twin_state[sensor])
            
        except Exception as e:
            logger.error(f"✗ Digital Twin response error: {e}")

    def sync_stage1(self) -> Dict:
        """Exchange state and allowlisted normal commands with Stage 1.

        A connector may remain read-only. Bidirectional connectors additionally
        return normal commands and publish the Twin snapshot to dedicated state
        registers. Unknown commands and non-binary actuator values are rejected.
        """
        state = self.stage1_connector.read_state()
        if state:
            with self._twin_lock:
                if self.digital_twin is None:
                    self.state_manager.apply_patch(state)
                else:
                    candidate = deepcopy(self.digital_twin.state)
                    for name, value in state.items():
                        if not hasattr(self.digital_twin.state, name.lower()):
                            raise ValueError(f"Unknown physical Stage 1 field: {name}")
                        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                            raise ValueError(f"Invalid physical Stage 1 reading: {name}")
                        setattr(candidate, name.lower(), value)
                    old = self.digital_twin.state
                    self.digital_twin.state = candidate
                    try:
                        self.state_manager.transition(self.digital_twin.snapshot())
                    except Exception:
                        self.digital_twin.state = old
                        raise

        # read_commands/publish_state are optional: only bidirectional
        # connectors define them (look them up on the class so a read-only
        # connector, or a test double, is never asked for commands).
        connector_type = type(self.stage1_connector)
        if callable(getattr(connector_type, 'read_commands', None)):
            self._apply_stage1_commands(self.stage1_connector.read_commands())
        if callable(getattr(connector_type, 'publish_state', None)):
            self.stage1_connector.publish_state(self.state_manager.snapshot())
        return state

    def _apply_stage1_commands(self, commands: Dict[str, int]) -> None:
        if not commands or not self.digital_twin:
            return
        unknown = set(commands) - self.stage1_command_allowlist
        if unknown:
            raise ValueError(f"Rejected non-allowlisted Stage 1 commands: {sorted(unknown)}")
        normalized: Dict[str, int] = {}
        for name, value in commands.items():
            try:
                normalized[name] = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Rejected non-numeric Stage 1 command {name}: {value!r}") from exc
            if normalized[name] not in (0, 1):
                raise ValueError(f"Rejected unsafe Stage 1 command {name}={value}; expected 0 or 1")

        # Establish a baseline on the first poll. This prevents startup from
        # replaying stale register contents as a fresh command.
        if self._last_stage1_commands is None:
            self._last_stage1_commands = normalized
            return
        changed = {
            name: value for name, value in normalized.items()
            if self._last_stage1_commands.get(name) != value
        }
        self._last_stage1_commands = normalized
        if not changed:
            return

        self.digital_twin.apply_actions(changed)
        twin_state = self.digital_twin.step()
        self.state_manager.transition(twin_state)
        self.twin_states.append({
            'timestamp': datetime.now().isoformat(),
            'trigger': 'stage1_command',
            'actions': changed,
            'resulting_state': twin_state,
        })
        logger.info("✓ Applied normal Stage 1 commands to Digital Twin: %s", changed)

    def _stage1_sync_loop(self) -> None:
        while not self._stage1_stop.wait(self.stage1_sync_interval_seconds):
            try:
                self.sync_stage1()
            except Exception as exc:
                logger.warning("Stage 1 synchronization failed: %s", exc)

    def _build_telemetry_event(
        self, packets: Optional[List[PacketEvent]], feature_vector: Dict
    ) -> TelemetryEvent:
        """Create the single telemetry contract shared by AD and SEM."""
        network: Dict = {}
        if packets:
            current = packets[-1]
            network = {
                'src_ip': current.src_ip, 'dst_ip': current.dst_ip,
                'src_port': current.src_port, 'dst_port': current.dst_port,
                'protocol': current.protocol, 'packet_size': current.size,
            }
        process = self.state_manager.snapshot()
        if not process and self.digital_twin:
            process = self.digital_twin.snapshot()
        # Preserve the Twin's native state and include the model-facing sensor
        # values in the same event.  This is the explicit bridge while their
        # naming schemes differ.
        model_sensors = SENSOR_FEATURES if FEATURES_AVAILABLE else [
            'AIT504.Pv', 'PIT501.Pv', 'AIT303.Pv', 'PIT503.Pv',
            'DPIT301.Pv', 'AIT503.Pv', 'AIT502.Pv'
        ]
        for name in [*model_sensors, 'P1_STATE']:
            if name in feature_vector:
                process.setdefault(name, feature_vector[name])
        previous = dict(self._previous_process_state)
        event = TelemetryEvent.create(
            event_id=f"event-{len(self.telemetry_events) + 1}",
            model_features=dict(feature_vector),
            network=network,
            process=process,
            previous_process=previous,
            state_change=build_state_change(previous, process),
            network_statistics={key: feature_vector.get(key, 0) for key in (
                'packet_count', 'total_bytes', 'bytes_per_sec', 'packets_per_sec',
                'unique_src_ips', 'unique_dst_ips', 'unique_ip_pairs',
                'avg_packet_size', 'max_packet_size', 'packet_size_range',
                'bytes_per_packet', 'small_packets_count')},
        )
        self.telemetry_events.append(event)
        self._previous_process_state = process

        return event

    @staticmethod
    def _attribute_process_novelty(signature):
        """Do not turn an unrelated request in an anomalous state into a drop rule."""
        if signature.get('attack_type') != 'PROCESS_NOVELTY':
            return
        actuators = {20: 'p101', 21: 'p201', 22: 'p301', 23: 'p203',
                     30: 'mv101', 31: 'mv201'}
        deviations = signature.get('feature_deviations', {})
        commands = signature.get('modbus_commands') or []
        signature['modbus_commands'] = [command for command in commands
            if command.get('function_code', command.get('function')) == 6
            and actuators.get(command.get('register')) in deviations
            and command.get('value') == deviations[actuators[command['register']]]['value']]
        signature['rule_attribution'] = ('matching anomalous actuator write'
            if signature['modbus_commands'] else 'no attributable actuator write; no rule')

    def _suppress_rule_for_persistent_state_anomaly(self, signature, detection):
        """A later packet cannot explain an anomaly already seen in the process.

        This is a conservative rule-export guard, not a decision override: the
        gateway still withholds requests while its state-only detector alarms.
        """
        if (not detection.is_anomaly
                or self.anomaly_detector.feature_source not in ('swat-stage1', 'swat-process')
                or getattr(detection, 'detection_basis', 'ensemble') != 'ensemble'
                or not self.detection_history
                or not self.detection_history[-1].is_anomaly):
            return
        signature['modbus_commands'] = []
        signature['rule_attribution'] = 'process anomaly persisted before current request; no new command rule'

    def _finalize_telemetry(self, event: TelemetryEvent, signature: Dict) -> None:
        """Add decoded Modbus context after SEM has examined the packet window."""
        commands = signature.get('modbus_commands') or []
        command = commands[0] if commands else {}
        if command:
            event.network.update({
                'function_code': command.get('function_code', command.get('function')),
                'register': command.get('register'),
                'value': command.get('value'),
            })
        elif event.model_features.get('modbus_function'):
            # Rule attribution may deliberately discard a packet candidate.
            # Preserve the observed command in telemetry for audit and replay.
            event.network.update({
                'function_code': event.model_features['modbus_function'],
                'register': event.model_features['modbus_register'],
                'value': event.model_features['modbus_value'],
            })

    def _extract_candidate_signature(
        self, telemetry: TelemetryEvent, packets: Optional[List[PacketEvent]] = None

    ) -> Dict:
        """Run SEM from shared Twin telemetry without waiting for AD's result."""
        sensor_list = SENSOR_FEATURES if FEATURES_AVAILABLE else [
            'AIT504.Pv', 'PIT501.Pv', 'AIT303.Pv', 'PIT503.Pv',
            'DPIT301.Pv', 'AIT503.Pv', 'AIT502.Pv'
        ]
        feature_vector = dict(telemetry.network_statistics)
        feature_vector.update({
            name: value for name, value in telemetry.process.items()
            if name in sensor_list or name == 'P1_STATE'
        })
        candidate = AnomalyDetectionResult(
            timestamp=datetime.now(),
            is_anomaly=False,
            ensemble_score=0.0,
            feature_vector=feature_vector,
            confidence=0.0,
            attack_type='UNKNOWN',
        )
        return self._extract_attack_signature(candidate, packets)
    
    def _extract_attack_signature(
        self,
        detection: AnomalyDetectionResult,
        packets: Optional[List[PacketEvent]] = None
    ) -> Dict:
        """
        Extract attack signature from detected anomaly.
        
        Uses SEM (Signature Extraction Module) approach from your existing code.
        Compares anomalous features to baseline statistics to extract patterns.
        
        Args:
            detection: AnomalyDetectionResult
            packets: Optional packet list for additional context
            
        Returns:
            Dictionary with signature information (SEM format)
        """
        # Use actual sensor features from your module if available
        sensor_list = SENSOR_FEATURES if FEATURES_AVAILABLE else [
            'AIT504.Pv', 'PIT501.Pv', 'AIT303.Pv', 'PIT503.Pv',
            'DPIT301.Pv', 'AIT503.Pv', 'AIT502.Pv'
        ]
        
        network_list = NETWORK_FEATURES if FEATURES_AVAILABLE else [
            'bytes_per_sec', 'unique_dst_ips', 'unique_src_ips',
            'bytes_per_packet', 'max_packet_size', 'packet_size_range',
            'avg_packet_size', 'packets_per_sec', 'packet_count',
            'total_bytes', 'small_packets_count', 'unique_ip_pairs'
        ]
        
        features = detection.feature_vector
        
        # Initialize signature using SEM-style structure
        signature = {
            'timestamp': detection.timestamp.isoformat(),
            'attack_type': detection.attack_type or 'UNKNOWN',
            'anomaly_score': detection.ensemble_score,
            'feature_deviations': {},      # SEM: stats of anomalous features
            'affected_sensors': [],         # SEM: which sensors are anomalous
            'network_indicators': {},       # SEM: network patterns
            'src_ips': [],
            'dst_ips': [],
            'ports': [],
            'ip_pairs': [],
            'modbus_commands': [],
            'window_command_counts': [],
        }
        
        normal_ranges = {
            'AIT504.Pv': (0.0, 2.0),
            'PIT501.Pv': (200.0, 240.0),
            'AIT303.Pv': (25.0, 70.0),
            'PIT503.Pv': (180.0, 210.0),
            'DPIT301.Pv': (0.0, 25.0),
            'AIT503.Pv': (20.0, 55.0),
            'AIT502.Pv': (170.0, 220.0),
        }

        # Identify affected sensors (SEM approach: compare to normal baseline)
        for sensor in sensor_list:
            if sensor not in features:
                continue
            value = features.get(sensor, 0)
            low, high = normal_ranges.get(sensor, (float('-inf'), float('inf')))
            if value < low or value > high:
                signature['affected_sensors'].append(sensor)
                signature['feature_deviations'][sensor] = {
                    'value': float(value),
                    'expected_range': [float(low), float(high)],
                    'deviation_magnitude': float(min(abs(value - low), abs(value - high)))
                }
        
        # Extract network indicators (SEM style statistical patterns)
        signature['network_indicators'] = {
            'bytes_per_sec': float(features.get('bytes_per_sec', 0)),
            'packets_per_sec': float(features.get('packets_per_sec', 0)),
            'unique_src_ips': int(features.get('unique_src_ips', 0)),
            'unique_dst_ips': int(features.get('unique_dst_ips', 0)),
            'bytes_per_packet': float(features.get('bytes_per_packet', 0)),
            'total_bytes': float(features.get('total_bytes', 0))
        }
        
        # If we have packet data, extract IP/port details
        if packets:
            from collections import defaultdict
            
            src_ips = set([p.src_ip for p in packets])
            dst_ips = set([p.dst_ip for p in packets])
            ports = set([p.dst_port for p in packets if p.dst_port])
            
            signature['src_ips'] = list(src_ips)[:5]
            signature['dst_ips'] = list(dst_ips)[:5]
            signature['ports'] = list(ports)[:3]
            signature['ip_pairs'] = [
                f"{p.src_ip}_{p.dst_ip}" for p in packets[:5]
            ]

            # Decode Modbus/TCP FC06 requests from captured TCP payloads.
            # MBAP header is 7 bytes; function, register and value follow.
            command_counts = {}
            for index, packet in enumerate(packets):
                if (packet.protocol != 'tcp' or
                        (packet.dst_port != 5020 and
                         getattr(packet, 'modbus_payload', None) is None)):
                    continue
                try:
                    payload = getattr(packet, 'modbus_payload', None)
                    if payload is None:
                        if not packet.raw_data:
                            continue
                        from scapy.all import IP, Raw
                        dissected = IP(packet.raw_data)
                        if not dissected.haslayer(Raw):
                            continue
                        payload = bytes(dissected[Raw].load)
                    if len(payload) >= 12 and payload[2:4] == b'\x00\x00' and payload[7] == 6:
                        command = {
                            'function': 6,
                            'function_code': 6,
                            'register': int.from_bytes(payload[8:10], 'big'),
                            'value': int.from_bytes(payload[10:12], 'big'),
                            'src_ip': packet.src_ip,
                            'dst_ip': packet.dst_ip,
                        }
                        key = (command['function_code'], command['register'], command['value'])
                        command_counts[key] = command_counts.get(key, 0) + 1
                        if index == len(packets) - 1:
                            signature['modbus_commands'].append(command)
                except Exception:
                    continue
            signature['window_command_counts'] = [
                {'function_code': function, 'register': register, 'value': value,
                 'count': count}
                for (function, register, value), count in sorted(command_counts.items())
            ]
        
        logger.info(f"📋 Candidate signature before detection (SEM format): {json.dumps(signature, indent=2)}")
        return signature
    
    def get_pipeline_status(self) -> Dict:
        """Get current pipeline status."""
        uptime = None
        if self.start_time:
            uptime = (datetime.now() - self.start_time).total_seconds()
        
        return {
            'state': self.state.value,
            'uptime_seconds': uptime,
            'statistics': self.stats,
            'firewall_status': self.firewall_manager.get_rule_statistics(),
            'detection_history_count': len(self.detection_history),
            'telemetry_event_count': len(self.telemetry_events),
            'decision_count': len(self.decision_history),
        }
    
    def get_recent_detections(self, limit: int = 10) -> List[Dict]:
        """Get recent anomaly detections."""
        anomalies = [d for d in self.detection_history if d.is_anomaly]
        return [d.to_dict() for d in anomalies[-limit:]]
    
    def export_session_data(self, filepath: str) -> None:
        """Export session data to JSON."""
        data = {
            'session_start': self.start_time.isoformat() if self.start_time else None,
            'session_end': datetime.now().isoformat(),
            'pipeline_status': self.get_pipeline_status(),
            'recent_detections': self.get_recent_detections(limit=100),
            'applied_rules': self.applied_rules,
            'telemetry': [event.to_dict() for event in self.telemetry_events[-100:]],
            'decisions': self.decision_history[-100:],
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        
        logger.info(f"📤 Exported session data to {filepath}")
        
        # Also export firewall rules
        rules_file = filepath.replace('.json', '_rules.json')
        self.firewall_manager.export_rules(rules_file)


def main():
    """Example usage of the orchestrator."""
    
    # Initialize orchestrator (with simulated network)
    orchestrator = IntegrationOrchestrator(
        detector_model_path=None,  # Will skip model loading
        use_real_network=False,    # Use simulated network
        firewall_enabled=True,
        dry_run=True               # Don't actually apply rules
    )
    
    try:
        # Start pipeline
        orchestrator.start()
        
        logger.info("\n=== PROCESSING SIMULATED NORMAL TRAFFIC ===")
        results = orchestrator.process_simulated_traffic(
            normal_count=100,
            attack_count=0
        )
        logger.info(f"Normal traffic results: {json.dumps(results, indent=2)}")
        
        logger.info("\n=== PROCESSING SIMULATED ATTACK TRAFFIC ===")
        results = orchestrator.process_simulated_traffic(
            normal_count=50,
            attack_count=50,
            attack_type='exfiltration'
        )
        logger.info(f"Attack traffic results: {json.dumps(results, indent=2)}")
        
        # Get status
        logger.info("\n=== PIPELINE STATUS ===")
        status = orchestrator.get_pipeline_status()
        logger.info(json.dumps(status, indent=2))
        
        # Export session
        orchestrator.export_session_data('/tmp/orchestrator_session.json')
        
    finally:
        orchestrator.stop()


if __name__ == '__main__':
    main()
