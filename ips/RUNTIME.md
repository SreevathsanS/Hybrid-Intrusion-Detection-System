# Phase 2C runtime checks

These are Windows Python 3.10 callback measurements. They exclude packet construction, kernel scheduling, actual NFQUEUE, network I/O, periodic expiry and dashboard work. Packet bytes are synthetic TCP SYN and data segments to destination port 443, not browser sessions or valid TLS. The test sends no packets. It uses the saved classifier, production rule thresholds, a simulated queue and a warmup period of zero.

From the repository root install ips/requirements-ml.txt and run with OMP_NUM_THREADS=4 for timing.

```sh
python -X utf8 -m unittest discover -s ips/test -v
python -m ips.runtime_benchmark
```

## Observations on this host

| Workload | Packets/s | Median / p95 / p99 callback (ms) | Dropped |
| --- | ---: | --- | ---: |
| Original, 300 sources x 10 packets | 2,151 | 0.211 / 2.407 / 3.330 | 0 |
| Updated, 300 sources x 10 packets | 1,914 | 0.279 / 2.386 / 3.246 | 0 |
| Original, 12 sources x 200 packets | 486 | 2.059 / 4.575 / 9.374 | 612 |
| Updated, 12 sources x 200 packets | 1,704 | 0.276 / 2.880 / 4.407 | 0 |
| Updated, 300 sources x 10 packets paced at 500/s | 499 | 0.430 / 3.531 / 5.151 | 0 |

The paced test took about six seconds. Its p99 from scheduled arrival to verdict was 17.292 ms including Python sleep and OS wake-up delays. These single runs do not establish sustained capacity or a general false-positive rate. For the original measurement the same two unpaced loops used commit 5daa0b4 with the original host aggregation cadence.

The original connection rule counted data packets. It now counts TCP SYN without ACK, including retransmissions. Direction-dependent checks require explicit direction information. The current INPUT handler does not provide it, so the forward-only rule cannot establish one-way traffic. Other volume checks still run. Host inference starts at 21 packets and repeats every ten packets in a window capped at 2,048 entries. This reduces callback work but may delay or miss detections. Revalidate on labeled packet captures before deployment.

## Isolated contract verification

Use a separate Python environment with the following packages and the solcjs 0.8.28 executable. The test uses ephemeral PyEVM accounts and a temporary log directory. It directly starts a block via BlockManager. It never invokes main.py or changes system firewall rules.

```sh
python -m pip install numpy web3==7.13.0 eth-tester==0.13.0b1 py-evm==0.12.1b1
solcjs --bin --abi blockchain_module/contracts/IDSLogStorage.sol -o build
python -X utf8 -m ips.verify_chain build
```

The five-second block expired after 5.031 seconds. The ten-second session closed after 10.07 seconds. The test checked local JSONL, transaction success, contract count and stored fields. Production startup still requires the configured Ganache deployment. The 256-entry asynchronous queue is best effort. Failed or backlogged submissions can be lost. Local records are written first. No public chain was used.

Live Linux queue latency, genuine browsing, mixed traffic under sustained load and model sensitivity at the new cadence remain unmeasured.
