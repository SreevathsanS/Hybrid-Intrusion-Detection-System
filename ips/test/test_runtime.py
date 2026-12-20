import json
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from ips.attack_logger import AttackLogger
from ips.behavior_engine import BehaviorEngine
from ips.block_manager import BlockManager
from ips.flow_manager import FlowManager
from ips.host_aggregator import HostAggregator
from ips.volumetric_engine import VolumetricEngine


class RuntimeTests(unittest.TestCase):
    def test_connection_and_port_counts(self):
        engine = BehaviorEngine(connection_burst_threshold=3, port_scan_threshold=3)
        packet = dict(src_ip="192.0.2.1", dst_port=443, timestamp=1)
        for _ in range(200):
            self.assertEqual(engine.check(dict(packet, new_connection=False)), (False, None))
        for _ in range(3):
            result = engine.check(dict(packet, new_connection=True))
        self.assertEqual(result, (True, "CONNECTION_BURST"))
        for port in (80, 81, 82):
            result = engine.check(dict(packet, timestamp=10, dst_port=port))
        self.assertEqual(result, (True, "PORT_SCAN"))
        engine.expire_sources()
        self.assertFalse(engine.source_activity)

    def test_rolling_counts_and_unknown_direction(self):
        engine = VolumetricEngine(forward_threshold=2, syn_threshold=3)
        packet = dict(src_ip="192.0.2.1", packet_size=40, timestamp=1, tcp_flags="S")
        engine.check(packet)
        self.assertEqual(engine.check(packet), (False, None))
        self.assertEqual(engine.check(packet), (True, "SYN_FLOOD"))
        self.assertEqual(engine.check(dict(packet, timestamp=10)), (False, None))
        for _ in range(2):
            result = engine.check(dict(packet, timestamp=20, is_forward=True, tcp_flags=""))
        self.assertEqual(result, (True, "FORWARD_ONLY_FLOOD"))
        engine.expire_sources()
        self.assertFalse(engine.source_stats)

    def test_host_cadence_and_expiry(self):
        hosts = HostAggregator(stride=10)
        hits = [i for i in range(1, 45) if hosts.update(
            dict(src_ip="example", packet_size=80, timestamp=i/100))]
        self.assertEqual(hits, [21, 31, 41])
        hosts.expire_sources(12)
        self.assertFalse(hosts.host_table)
        self.assertFalse(hosts.remaining)

    def test_block_cleanup(self):
        flows = FlowManager()
        ip = "192.0.2.9"
        flows.update_flow(dict(src_ip=ip, dst_ip="192.0.2.1", src_port=12000,
                               dst_port=80, protocol=6, packet_size=40, timestamp=1))
        with tempfile.TemporaryDirectory() as tmp:
            blocks = BlockManager(flow_manager=flows, log_file=Path(tmp)/"blocks")
            with patch("time.time", return_value=1):
                blocks.block_ip(ip, "PORT_SCAN")
            self.assertFalse(flows.flow_table)
            self.assertTrue(blocks.is_blocked(ip))
            with patch("time.time", return_value=12):
                blocks.expire_blocks()
            self.assertFalse(blocks.is_blocked(ip))
            blocks.expire_blocks()
            self.assertFalse(blocks.cooldown_ips)

    def test_slow_chain_does_not_hold_session(self):
        ready, release = Event(), Event()
        def submit(record):
            ready.set()
            release.wait(3)
            raise ConnectionError("offline test")

        with tempfile.TemporaryDirectory() as tmp, self.assertLogs(level="ERROR"):
            path = Path(tmp)/"log"
            logger = AttackLogger(path, submit)
            try:
                logger.log_session(dict(ip="example", attack_type="PORT_SCAN",
                                        confidence=1, duration=10, end_time=11, packet_count=1))
                self.assertTrue(ready.wait(1))
                self.assertEqual(json.loads(path.read_text())["src_ip"], "example")
            finally:
                release.set()
                logger.close()
