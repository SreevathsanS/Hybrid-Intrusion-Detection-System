import unittest
import pandas as pd

from ips.flow_manager import FlowManager
from ips.host_aggregator import HostAggregator
from ips.train import build_features


class FeatureTests(unittest.TestCase):
    def test_bidirectional_flow_matches_csv(self):
        manager = FlowManager(packet_threshold=2)
        packet = dict(src_ip="10.0.0.9", dst_ip="10.0.0.1", src_port=5000,
                      dst_port=80, protocol="TCP", timestamp=10, packet_size=60, tcp_flags="S")
        self.assertEqual(manager.update_flow(packet), (None, None))
        key, live = manager.update_flow(dict(packet, src_ip="10.0.0.1", dst_ip="10.0.0.9",
                                            src_port=80, dst_port=5000, timestamp=10.5,
                                            packet_size=100, tcp_flags="A"))
        row = {"Flow Duration": 500000, "Total Fwd Packets": 1, "Total Backward Packets": 1,
               "Total Length of Fwd Packets": 60, "Total Length of Bwd Packets": 100,
               "Packet Length Mean": 80, "Packet Length Std": 20, "SYN Flag Count": 1,
               "ACK Flag Count": 1, "RST Flag Count": 0, "PSH Flag Count": 0,
               "Flow IAT Mean": 500000, "Flow IAT Std": 0}
        self.assertEqual(build_features(pd.DataFrame([row])).iloc[0].to_dict(), live)
        self.assertEqual(live["Packets_per_sec"], 4)
        manager.expire_flows()
        self.assertIsNone(manager.get_flow(key))

    def test_host_window(self):
        host = HostAggregator(window_size=10)
        for i in range(22):
            features = host.update(dict(src_ip="example", timestamp=i / 2, packet_size=i))
        self.assertEqual(features["Flow IAT Mean"], 500000)
        self.assertEqual(features["Total Packets"], 21)
        self.assertEqual(features["Packet Length Mean"], 11)
        self.assertEqual(features["Flow Duration"], 10000000)
