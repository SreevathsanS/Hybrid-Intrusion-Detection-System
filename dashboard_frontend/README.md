# Sentinel · Hybrid IDS dashboard

Run with Node 24 and npm from this directory.

```sh
npm ci
npm start
```

Open [Demo mode](http://localhost:3000/?demo=1) to explore simulated events without the sensor. Live mode connects to the current hostname on port 8001 at /ws/live. Set REACT_APP_WS_URL before starting or building to use a different WebSocket endpoint. HTTPS pages require WSS. Keep the live service on a trusted private network.

From the repository root, run the dashboard API in a Python environment with FastAPI and uvicorn[standard] installed.

```sh
python -m uvicorn dashboard_backend.main:app --host 127.0.0.1 --port 8001
```

The backend reads ips/logs by default. Set IDS_LOG_DIR to the absolute shared log directory before starting the API if the sensor runs elsewhere. System, blockchain and active-session files older than 15 seconds are considered stale. Check clock synchronization between the sensor and host.

The timeline covers up to 500 completed sessions and ends at the latest logged minute. The distribution uses up to 200 records. History search and transaction details cover the latest 20 sessions. The chain view shows hashes only when present in the source logs. The asynchronous IPS logger does not backfill transaction hashes into existing local records. JSON export saves the current snapshot, including source addresses.

Run tests and build with:

```sh
npm test -- --watchAll=false --runInBand
npm run build
```
