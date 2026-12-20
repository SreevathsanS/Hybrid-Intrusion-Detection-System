"""Exercise real timers and the Solidity logger using an ephemeral PyEVM chain."""
import json
import sys
import tempfile
import time
from pathlib import Path

from web3 import EthereumTesterProvider, Web3
from blockchain_module.scripts.realtime_store_log import store_realtime_log
from ips.attack_logger import AttackLogger
from ips.attack_session_manager import AttackSessionManager
from ips.block_manager import BlockManager
from ips.expiry_engine import ExpiryEngine
from ips.flow_manager import FlowManager

if __name__ == "__main__":
    w3 = Web3(EthereumTesterProvider())
    account = w3.eth.accounts[0]
    abi = json.loads(Path("blockchain_module/abi/IDSLogStorage.json").read_text())
    code = next(Path(sys.argv[1]).glob("*IDSLogStorage.bin")).read_text()
    factory = w3.eth.contract(abi=abi, bytecode=code)
    tx = factory.constructor().transact({"from": account})
    address = w3.eth.wait_for_transaction_receipt(tx).contractAddress
    contract = w3.eth.contract(address=address, abi=abi)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sessions.jsonl"
        def submit(record):
            return store_realtime_log(record, (w3, contract, account))

        logger = AttackLogger(path, submit)
        sessions = AttackSessionManager(logger, session_timeout=10)
        blocks = BlockManager(5, log_file=Path(tmp)/"blocks.json", attack_session_manager=sessions)
        expiry = ExpiryEngine(FlowManager(), None, None, blocks, sessions, interval=1)
        ip = "192.0.2.7"
        started = time.monotonic()
        blocks.block_ip(ip, "PORT_SCAN")
        assert blocks.is_blocked(ip)
        expiry.start()
        try:
            while blocks.is_blocked(ip) and time.monotonic() - started < 8:
                time.sleep(0.05)
            elapsed = time.monotonic() - started
            assert 5 <= elapsed < 7 and not blocks.is_blocked(ip)
            while not path.exists() and time.monotonic() - started < 14:
                time.sleep(0.05)
        finally:
            expiry.stop()
            logger.close()
        assert json.loads(path.read_text())["src_ip"] == ip
        assert contract.functions.getLogCount().call() == 1
        row = contract.functions.getLog(0).call()
        assert row[1] == ip and row[5] == "PORT_SCAN" and len(row[6]) == 64
        print(f"Unblocked after {elapsed:.3f}s. Local session and contract readback verified.")
