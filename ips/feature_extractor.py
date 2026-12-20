"""Shared XGBoost schema. Duration and IAT are microseconds, rates are per second."""

FEATURE_NAMES = [
    "Flow Duration",
    "Total Packets",
    "Total Bytes",
    "Packet Length Mean",
    "Packet_Size_Var",
    "Packets_per_sec",
    "Bytes_per_sec",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "SYN Flag Count",
    "RST Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "Flow IAT Mean",
    "Flow IAT Std"
]

CLASSES = [
    "BENIGN", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest",
    "DoS slowloris", "FTP-Patator", "PortScan", "SSH-Patator",
]
