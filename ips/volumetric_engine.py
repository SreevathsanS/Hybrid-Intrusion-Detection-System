from collections import deque
import time
import threading


class VolumetricEngine:
    def __init__(
        self,
        window_size=3,                 # seconds
        pps_threshold=5000,            # packets per second
        bps_threshold=5_000_000,       # bytes per second (5 MB/s)
        syn_threshold=200,             # SYN packets in window
        forward_threshold=500,         # forward-only packets
        debug=False
    ):
        self.window_size = window_size
        self.pps_threshold = pps_threshold
        self.bps_threshold = bps_threshold
        self.syn_threshold = syn_threshold
        self.forward_threshold = forward_threshold
        self.debug = debug

        self.source_stats = {}
        self.lock = threading.RLock()

    # ---------------------------------------------------------
    # Main Detection Function
    # ---------------------------------------------------------
    def check(self, packet_info):

        src_ip = packet_info["src_ip"]
        now = packet_info["timestamp"]

        with self.lock:

            if src_ip not in self.source_stats:
                self.source_stats[src_ip] = (deque(), [0] * 5)
            entries, totals = self.source_stats[src_ip]
            flags = packet_info.get("tcp_flags", "")
            direction = packet_info.get("is_forward")
            delta = (packet_info["packet_size"], "S" in flags, "A" in flags,
                     direction is True, direction is False)
            entries.append((now, delta))
            for i, value in enumerate(delta):
                totals[i] += value
            while entries[0][0] < now - self.window_size:
                _, old = entries.popleft()
                for i, value in enumerate(old):
                    totals[i] -= value
            packet_count = len(entries)
            total_bytes, syn_count, ack_count, forward_packets, backward_packets = totals

            # Give a new source a 100 ms observation window. A single
            # packet has no measured interarrival rate.
            duration = max(now - entries[0][0], min(0.1, self.window_size))

            pps = packet_count / duration
            bps = total_bytes / duration

            if self.debug:
                print(
                    f"[VOL DEBUG] IP={src_ip} | "
                    f"PPS={pps:.2f} | BPS={bps:.2f} | "
                    f"SYN={syn_count} | ACK={ack_count} | "
                    f"FWD={forward_packets} | BWD={backward_packets}"
                )

            # =====================================================
            # 1️⃣ SYN Flood (check BEFORE PPS)
            # =====================================================
            if (
                syn_count >= self.syn_threshold
                and ack_count < (syn_count * 0.2)
            ):
                return True, "SYN_FLOOD"

            # =====================================================
            # 2️⃣ High PPS
            # =====================================================
            if pps >= self.pps_threshold:
                # Only skip if it's a LOW-rate SYN scan (port scan behaviour)
                # A real SYN flood will already be caught above by syn_threshold
                # So if we're here with high PPS, it's a flood regardless
                return True, "DDoS_PPS"

            # =====================================================
            # 3️⃣ High BPS
            # =====================================================
            if bps >= self.bps_threshold:
                return True, "DDoS_BPS"

            # =====================================================
            # 4️⃣ Forward-only Flood
            # =====================================================
            if (
                forward_packets >= self.forward_threshold
                and backward_packets == 0
            ):
                return True, "FORWARD_ONLY_FLOOD"

        return False, None

    # ---------------------------------------------------------
    def expire_sources(self):
        cutoff = time.time() - self.window_size
        with self.lock:
            for ip in list(self.source_stats):
                entries, _ = self.source_stats[ip]
                if entries[-1][0] < cutoff:
                    del self.source_stats[ip]
