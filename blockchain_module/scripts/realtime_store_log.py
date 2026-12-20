# realtime_store_log.py
import json
import hashlib
import time
import os
from web3 import Web3

LAST_WRITE = {}
BLOCKCHAIN_COOLDOWN =10  # seconds per IP per attack

# ------------------------------
# CONNECT TO GANACHE
# ------------------------------
GANACHE_URL = "http://192.168.111.1:7545"
def connect():
    client = Web3(Web3.HTTPProvider(os.getenv("GANACHE_URL", GANACHE_URL),
                                    request_kwargs={"timeout": 5}))
    address = Web3.to_checksum_address(os.environ["CONTRACT_ADDRESS"])
    account = os.getenv("DEPLOYED_ACCOUNT") or client.eth.accounts[0]
    path = os.path.join(os.path.dirname(__file__), "..", "abi", "IDSLogStorage.json")
    with open(path) as abi_file:
        abi = json.load(abi_file)
    return client, client.eth.contract(address=address, abi=abi), account


def store_realtime_log(event, connection=None):
    key = (event["src_ip"], event["attack_type"])
    now = time.monotonic()
    if now - LAST_WRITE.get(key, float("-inf")) < BLOCKCHAIN_COOLDOWN:
        return None
    web3, contract, account = connection or connect()
    ids_log = {
        "timestamp": event["timestamp"],
        "src_ip": event["src_ip"],
        "dst_ip": "N/A",
        "protocol": "TCP",
        "prediction": "Attack",
        "attack_type": event["attack_type"]
    }

    log_string = json.dumps(ids_log, sort_keys=True)
    log_hash = hashlib.sha256(log_string.encode()).hexdigest()

    tx_hash = contract.functions.storeLog(
        ids_log["src_ip"], ids_log["dst_ip"], ids_log["protocol"],
        ids_log["prediction"], ids_log["attack_type"], log_hash
    ).transact({"from": account, "gas": 3000000})
    receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt.status != 1:
        raise RuntimeError("Log transaction reverted")
    LAST_WRITE[key] = time.monotonic()
    return web3.to_hex(tx_hash)
