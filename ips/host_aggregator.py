from collections import deque
import threading
import numpy as np

class HostAggregator:

    def __init__(self, window_size=10, stride=1):
        self.stride = stride
        self.remaining = {}
        self.window_size = window_size
        self.host_table = {}
        self.lock = threading.RLock()

    def update(self, packet_info):

        src_ip = packet_info["src_ip"]
        now = packet_info["timestamp"]

        with self.lock:
            packets = self.host_table.setdefault(src_ip, deque(maxlen=2048))
            packets.append((now, packet_info["packet_size"], packet_info.get("tcp_flags", "")))
            while packets and now - packets[0][0] > self.window_size:
                packets.popleft()
            if len(packets) <= 20:
                self.remaining[src_ip] = 0
            elif not self.remaining.get(src_ip):
                self.remaining[src_ip] = self.stride - 1
                return self._extract_features(packets)
            else:
                self.remaining[src_ip] -= 1
        return None

    def _extract_features(self, packets):
        times, sizes, flags = zip(*packets)
        duration = max(times[-1] - times[0], 1e-6)
        total = sum(sizes)
        iat_array = np.diff(times) * 1_000_000
        packets_per_sec = len(packets) / duration
        bytes_per_sec = total / duration

        return {
            "Flow Duration": duration * 1_000_000,
            "Total Packets": len(packets),
            "Total Bytes": total,
            "Packet Length Mean": float(np.mean(sizes)),
            "Packet_Size_Var": float(np.var(sizes)),
            "Packets_per_sec": packets_per_sec,
            "Bytes_per_sec": bytes_per_sec,
            "Total Fwd Packets": len(packets),
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": total,
            "Total Length of Bwd Packets": 0,
            "SYN Flag Count": sum("S" in value for value in flags),
            "RST Flag Count": sum("R" in value for value in flags),
            "ACK Flag Count": sum("A" in value for value in flags),
            "PSH Flag Count": sum("P" in value for value in flags),
            "Flow IAT Mean": float(np.mean(iat_array)),
            "Flow IAT Std": float(np.std(iat_array)),
        }

    def expire_sources(self, now):
        with self.lock:
            for ip in list(self.host_table):
                if now - self.host_table[ip][-1][0] > self.window_size:
                    del self.host_table[ip]
                    self.remaining.pop(ip, None)

    def reset(self):
        with self.lock:
            self.host_table.clear()
            self.remaining.clear()