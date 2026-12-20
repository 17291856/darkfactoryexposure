# Exposure — Stage 4 HTTP Backend & Dashboard Service

Zero-dependency Node.js 24 (`node:http`, `node:sqlite`, `node:crypto`) HTTP backend and self-contained ops dashboard implementing Exposure Stage 4 (Stages 1–3 plus advisory amendments & withdrawals, late-discovered exploits `exploited.since`, moment-based exposure timelines, 14-day late scans, `known` knowledge-cutoff queries, accepted risk with planner integration, and Stage-1/2/3/4 state takeover).

## Build and Run with Docker

From `stage-4/`:

```bash
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 -v exposure-stage-4-data:/app/data exposure-stage-4
```

Wait for readiness:

```bash
curl -fsS http://127.0.0.1:8080/health
```

Open the ops dashboard in a browser (no external network requests):

```text
http://127.0.0.1:8080/dashboard
```

The container requires **no outbound network access at runtime** (`docker run --network none` or isolated container network with mapped port works without external calls), honors `-e PORT=<port>`, and persists durable SQLite WAL (`PRAGMA synchronous = FULL`) state in `/app/data/exposure.db` across restarts and `SIGKILL`.

Stop and clean up:

```bash
docker rm -f exposure-stage-4
```

## Run Locally (Node.js 24+)

```bash
DATA_DIR=./data PORT=8080 node src/index.js
```

## Run Tests (Node.js 24+)

```bash
node --test test/*.test.js
```
