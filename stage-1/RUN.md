# Exposure — Stage 1 HTTP Backend Service

Zero-dependency Node.js 24 (`node:http`, `node:sqlite`, `node:crypto`) HTTP backend implementing Exposure Stage 1 (Sections 1–14).

## Build and Run with Docker

From `stage-1/`:

```bash
docker build -t exposure-stage-1 .
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 -v exposure-stage-1-data:/app/data exposure-stage-1
```

Wait for readiness:

```bash
curl -fsS http://127.0.0.1:8080/health
```

The container requires **no outbound network access at runtime** (`docker run --network none` or isolated container network with mapped port works without external calls), honors `-e PORT=<port>`, and persists durable SQLite WAL (`PRAGMA synchronous = FULL`) state in `/app/data/exposure.db` across restarts and `SIGKILL`.

Stop and clean up:

```bash
docker rm -f exposure-stage-1
```

## Run Locally (Node.js 24+)

```bash
DATA_DIR=./data PORT=8080 node src/index.js
```

## Run Tests (Node.js 24+)

```bash
node --test test/*.test.js
```
