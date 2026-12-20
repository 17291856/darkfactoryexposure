import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

export const TOKENS = {
  feed: 'feed-tok-s4',
  scanner: 'scan-tok-s4',
  ops: 'ops-tok-s4',
  t1: 'team1-tok-s4',
  t2: 'team2-tok-s4',
};

export async function startServer(dbPath = ':memory:') {
  const store = new ExposureStore(dbPath);
  const server = createAppServer(store);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    store,
    server,
    port,
    baseUrl,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      store.close();
    },
  };
}

export function createTempDir(prefix = 'exposure-s4-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function request(baseUrl, method, urlPath, { token, idemKey, body, rawBody, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlPath, baseUrl);
    const reqHeaders = { ...headers };
    if (token !== undefined) {
      reqHeaders['Authorization'] = `Bearer ${token}`;
    }
    if (idemKey !== undefined) {
      reqHeaders['Idempotency-Key'] = idemKey;
    }
    let payload = null;
    if (rawBody !== undefined) {
      payload = Buffer.from(rawBody, 'utf8');
      reqHeaders['Content-Type'] = reqHeaders['Content-Type'] || 'application/json';
      reqHeaders['Content-Length'] = String(payload.length);
    } else if (body !== undefined) {
      payload = Buffer.from(JSON.stringify(body), 'utf8');
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = String(payload.length);
    }

    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          if (text.length > 0 && (res.headers['content-type'] || '').includes('application/json')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function resetDefault(baseUrl, overrides = {}) {
  const payload = {
    feed_token: TOKENS.feed,
    scanner_token: TOKENS.scanner,
    ops_token: TOKENS.ops,
    teams: [
      { team_id: 'team-1', token: TOKENS.t1 },
      { team_id: 'team-2', token: TOKENS.t2 },
    ],
    deployments: [
      { deployment_id: 'd1', team_id: 'team-1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd2', team_id: 'team-2', criticality: 2, windows: [0, 1, 2, 3, 4, 5, 6] },
    ],
    ...overrides,
  };
  const res = await request(baseUrl, 'POST', '/_test/reset', { body: payload });
  if (res.status !== 204) {
    throw new Error(`reset failed: ${res.status} ${res.text}`);
  }
  return res;
}

export async function waitForHealth(baseUrl, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await request(baseUrl, 'GET', '/health');
      if (res.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Server at ${baseUrl} did not become healthy within ${timeoutMs}ms`);
}

export function spawnServerProcess(entryPath, { port, dataDir }) {
  const child = spawn(process.execPath, [entryPath], {
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      DATA_DIR: dataDir,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return child;
}
