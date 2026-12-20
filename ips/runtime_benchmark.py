"""Offline callback timing. No sockets, firewall changes or transmitted packets."""
import contextlib
import io
import json
import sys
import tempfile
import time
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import Mock, patch

import numpy as np
from scapy.all import IP, TCP
from ips.behavior_engine import BehaviorEngine
from ips.block_manager import BlockManager
from ips.completed_detector import CompletedDetector
from ips.flow_manager import FlowManager
from ips.host_aggregator import HostAggregator
from ips.ml_engine import MLEngine
from ips.volumetric_engine import VolumetricEngine

with patch.dict(sys.modules, {"netfilterqueue": Mock()}):
    from ips.nfqueue_handler import InlineIPS


class Packet:
    def __init__(self, data):
        self.data = data
        self.verdict = None

    def get_payload(self):
        return self.data

    def accept(self):
        self.verdict = "accept"

    def drop(self):
        self.verdict = "drop"


def run(model, sources, count, folder, rate=0):
    flows = FlowManager(5, 10, completed_detector=CompletedDetector())
    behavior = BehaviorEngine()
    volume = VolumetricEngine(5, 20000, 5000000, 50, 500)
    path = Path(folder) / f"{sources}.jsonl"
    blocks = BlockManager(5, log_file=path, behavior_engine=behavior,
                          volumetric_engine=volume, flow_manager=flows)
    inline = InlineIPS(flows, behavior, volume, model, blocks, None, HostAggregator(stride=10))
    inline.warmup_period = 0
    packets = []
    for i in range(sources):
        ip = f"198.18.{i // 250}.{i % 250 + 1}"
        for j in range(count):
            tcp = TCP(sport=40000, dport=443, flags="S" if not j else "PA", seq=j*256)
            packets.append(Packet(bytes(IP(src=ip, dst="192.0.2.1") / tcp /
                                        (b"x"*256 if j else b""))))
    timings = []
    delays = []
    start = perf_counter_ns()
    for index, packet in enumerate(packets):
        if rate:
            due = start + index * 1_000_000_000 // rate
            remaining = due - perf_counter_ns()
            if remaining > 0:
                time.sleep(remaining / 1e9)
        t = perf_counter_ns()
        inline.process_packet(packet)
        timings.append((perf_counter_ns() - t)/1000)
        if rate:
            delays.append((perf_counter_ns() - due)/1000)
    elapsed = (perf_counter_ns() - start)/1e9
    assert all(p.verdict for p in packets)
    return dict(target_pps=rate, scheduled_to_verdict_p99_us=round(float(np.percentile(delays, 99)), 2) if rate else None,
                packets=len(packets), drops=sum(p.verdict=="drop" for p in packets),
                blocked=len(blocks.blocked_ips), pps=round(len(packets)/elapsed),
                latency_us=np.percentile(timings, [50, 95, 99]).round(2).tolist(),
                reasons=sorted({v["attack_type"] for v in blocks.blocked_ips.values()}))


if __name__ == "__main__":
    model = MLEngine("ips/ips_multiclass_enhanced_model.json",
                     "ips/ips_label_enhanced_encoder.pkl", 0.85)
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        results = [run(model, n, k, tmp) for n, k in [(300, 10), (12, 200)]]
        results.append(run(model, 300, 10, tmp, rate=500))
    print(json.dumps(results))
