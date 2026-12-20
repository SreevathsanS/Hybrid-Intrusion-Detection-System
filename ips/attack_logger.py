import logging
import queue
import json
import os
import time
import threading


class AttackLogger:
    """
    Logs completed attack sessions to:
    1️⃣ Local JSONL file (dashboard consumption)
    2️⃣ Optional blockchain logger
    """

    def __init__(
        self,
        log_file="logs/attack_summary_log.jsonl",
        blockchain_logger=None
    ):
        self.log_file = log_file
        self.blockchain_logger = blockchain_logger
        self.lock = threading.RLock()

        # Ensure directory exists
        os.makedirs(os.path.dirname(self.log_file) or ".", exist_ok=True)
        self.pending = queue.Queue(maxsize=256)
        self.worker = threading.Thread(target=self._submit, daemon=True)
        self.worker.start()

    # ---------------------------------------------------------
    # Log Completed Attack Session
    # ---------------------------------------------------------
    def log_session(self, session):
        attack_record = {
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%S",
                time.localtime(session["end_time"])
            ),
            "src_ip": session["ip"],
            "attack_type": session["attack_type"],
            "confidence": session["confidence"],
            "duration_seconds": session["duration"],
            "packet_count": session["packet_count"]
        }

        # 1️⃣ Write to local JSONL file
        with self.lock:
            try:
                with open(self.log_file, "a") as f:
                    f.write(json.dumps(attack_record) + "\n")
            except Exception as e:
                print("[ATTACK LOGGER ERROR - FILE]", e)

        try:
            self.pending.put_nowait(dict(attack_record))
        except queue.Full:
            logging.error("Chain queue full, skipping submission for %s", session["ip"])
        return attack_record

    def _submit(self):
        while True:
            event = self.pending.get()
            try:
                if event is None:
                    return
                submit = self.blockchain_logger
                if submit is None:
                    from blockchain_module.scripts.realtime_store_log import store_realtime_log
                    submit = store_realtime_log
                tx = submit(event)
                if tx:
                    logging.info("Session %s stored in transaction %s", event["src_ip"], tx)
            except Exception:
                logging.exception("Chain submission failed for %s", event["src_ip"])
            finally:
                self.pending.task_done()

    def close(self):
        try:
            self.pending.put_nowait(None)
        except queue.Full:
            logging.warning("Chain backlog at shutdown")
        self.worker.join(timeout=3)
        if self.worker.is_alive():
            logging.warning("Chain submissions still pending at shutdown")
