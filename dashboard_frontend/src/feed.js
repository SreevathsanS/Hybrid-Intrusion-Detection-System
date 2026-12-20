import { useEffect, useState } from "react";

export const empty = {
  status: {},
  blockchain: {},
  live_attacks: [],
  recent_attacks: [],
  timeline: [],
  distribution: {},
};
const counts = [
  2, 4, 3, 6, 5, 7, 11, 8, 6, 7, 4, 5, 8, 15, 12, 10, 8, 12, 9, 6, 4, 5, 7, 6,
  10, 13, 19, 15, 11, 8, 10, 8, 5, 4, 6, 5, 8, 12, 10, 8, 11, 16, 23, 18, 13,
  14, 10, 7, 6, 8, 9, 7, 5, 8, 12, 15, 10, 9, 12, 8,
];
const kinds = ["PortScan", "SYN_FLOOD", "DDoS", "SSH-Patator", "DoS Hulk"];
const ip = (i) => "192.0.2." + (11 + i * 7);
export const sample = {
  status: { system_state: "UNDER_ATTACK", blocked_ips: [ip(0), ip(1)] },
  blockchain: { connected: true, block_number: 18462 },
  distribution: {
    PortScan: 76,
    SYN_FLOOD: 52,
    DDoS: 34,
    "SSH-Patator": 24,
    "DoS Hulk": 14,
  },
  timeline: counts.map((value, i) => ({
    count: value - 1,
    timestamp: "2026-12-20 14:" + String(i).padStart(2, "0"),
  })),
  recent_attacks: Array.from({ length: 20 }, (_, i) => ({
    timestamp:
      "2026-12-20T14:" +
      String(59 - i).padStart(2, "0") +
      ":" +
      String(52 - i * 2).padStart(2, "0"),
    src_ip: ip(i + 2),
    attack_type: kinds[i % 5],
    confidence: [0.994, 1, 0.978, 0.932, 0.988][i % 5],
    packet_count: 12 + ((i * 23) % 87),
    duration_seconds: 10 + (i % 4),
  })).reverse(),
  live_attacks: [0, 1, 2].map((i) => ({
    src_ip: ip(i),
    attack_type: kinds[i + 1],
    packet_count: 32 + i * 27,
    status: "ACTIVE",
  })),
};
export function useFeed(demo) {
  const [feed, setFeed] = useState(null);
  useEffect(() => {
    if (demo) return;
    let socket,
      retry,
      watchdog,
      stopped = false;
    const url =
      process.env.REACT_APP_WS_URL ||
      (window.location.protocol === "https:" ? "wss://" : "ws://") +
        (window.location.hostname || "localhost") +
        ":8001/ws/live";
    function reconnect() {
      clearTimeout(watchdog);
      if (!stopped) {
        setFeed(null);
        retry = setTimeout(connect, 4000);
      }
    }
    function connect() {
      try {
        socket = new WebSocket(url);
      } catch {
        reconnect();
        return;
      }
      const reset = () => {
        clearTimeout(watchdog);
        watchdog = setTimeout(() => socket.close(), 10000);
      };
      reset();
      socket.onclose = reconnect;
      socket.onmessage = ({ data }) => {
        if (stopped) return;
        try {
          const d = JSON.parse(data);
          if (
            !d.status ||
            !d.blockchain ||
            !d.distribution ||
            ![d.timeline, d.live_attacks, d.recent_attacks].every(Array.isArray)
          )
            throw Error();
          setFeed(d);
          reset();
        } catch {
          socket.close();
        }
      };
    }
    connect();
    return () => {
      stopped = true;
      clearTimeout(retry);
      clearTimeout(watchdog);
      socket?.close();
    };
  }, [demo]);
  return demo ? sample : feed;
}
