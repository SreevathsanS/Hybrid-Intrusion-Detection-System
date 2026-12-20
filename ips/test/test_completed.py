import sys
import unittest
from unittest.mock import Mock, patch

import numpy as np
from scapy.all import IP, TCP

from ips.behavior_engine import BehaviorEngine
from ips.completed_detector import CompletedDetector
from ips.flow_manager import FlowManager
from ips.host_aggregator import HostAggregator
from ips.volumetric_engine import VolumetricEngine


class CompletedTests(unittest.TestCase):
    def test_short_packet_reaches_expiry_once(self):
        with patch.dict(sys.modules, {"netfilterqueue": Mock()}):
            from ips.nfqueue_handler import InlineIPS
        detector = CompletedDetector()
        flows = FlowManager(packet_threshold=5, flow_timeout=0, completed_detector=detector)
        blocker = Mock()
        blocker.is_blocked.return_value = False
        inline = InlineIPS(flows, BehaviorEngine(), VolumetricEngine(), Mock(),
                           blocker, Mock(), HostAggregator())
        inline.warmup_period = 0
        packet = Mock()
        packet.get_payload.return_value = bytes(IP(src="192.0.2.9", dst="192.0.2.1") /
                                                TCP(sport=50000, dport=22, flags="S"))
        inline.process_packet(packet)
        packet.accept.assert_called_once()
        with patch.object(detector.model, "inplace_predict",
                          wraps=detector.model.inplace_predict) as predict:
            flows.expire_flows()
            flows.expire_flows()
            predict.assert_called_once()
            values = predict.call_args.args[0]
            self.assertEqual(values.shape, (1, 18))
            self.assertEqual(values[0, -1], 22)
        blocker.block_ip.assert_not_called()
        packet.drop.assert_not_called()

    def test_threshold_and_alert(self):
        detector = CompletedDetector()
        flows = FlowManager(packet_threshold=5, flow_timeout=0, completed_detector=detector)
        for port in [22, 80]:
            flows.update_flow(dict(src_ip="192.0.2.9", dst_ip="192.0.2.1", src_port=50000,
                                   dst_port=port, protocol=6, packet_size=40, timestamp=1))
        with patch.object(detector.model, "inplace_predict", return_value=np.array([0.99, 0.5])):
            with self.assertLogs(level="WARNING") as logs:
                flows.expire_flows()
        self.assertEqual(len(logs.output), 1)
        self.assertIn("dst_port=22", logs.output[0])

    def test_rate_window(self):
        engine = VolumetricEngine(pps_threshold=100, bps_threshold=5000000)
        packet = dict(src_ip="192.0.2.9", packet_size=1400, timestamp=1)
        self.assertEqual(engine.check(packet), (False, None))
        for i in range(1, 10):
            outcome = engine.check(dict(packet, timestamp=1 + i * 0.001))
        self.assertEqual(outcome, (True, "DDoS_PPS"))
        self.assertEqual(engine.check(dict(packet, timestamp=10)), (False, None))
