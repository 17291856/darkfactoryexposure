import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

export const TOKENS = {
  feed: 'tok-feed-stage3',
  scanner: 'tok-scanner-stage3',
  ops: 'tok-ops-stage3',
  teamA: 'tok-team-alpha',
  teamB: 'tok-team-beta',
};

export async function startTestServer(dbPath = null) {
  let tmpDir = null;
  let actualDbPath = dbPath;
  if (!actualDbPath) {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-s3-test-'));
    actualDbPath = path.join(tmpDir, 'exposure.db');
  }

  const store = new ExposureStore(actualDbPath);
  const server = createAppServer(store);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    dbPath: actualDbPath,
    store,
    server,
    async req(method, urlPath, { token, idemKey, body, rawBody, headers = {} } = {}) {
      const h = { ...headers };
      if (token) h.Authorization = `Bearer ${token}`;
      if (idemKey !== undefined) h['Idempotency-Key'] = idemKey;
      let payload;
      if (rawBody !== undefined) {
        payload = rawBody;
      } else if (body !== undefined) {
        h['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
      const res = await fetch(`${baseUrl}${urlPath}`, {
        method,
        headers: h,
        body: payload,
      });
      const text = await res.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      return { status: res.status, headers: res.headers, text, json };
    },
    async close(cleanup = true) {
      await new Promise((resolve) => server.close(resolve));
      store.close();
      if (cleanup && tmpDir) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  };
}

export async function resetBasic(srv, deployments) {
  const res = await srv.req('POST', '/_test/reset', {
    body: {
      feed_token: TOKENS.feed,
      scanner_token: TOKENS.scanner,
      ops_token: TOKENS.ops,
      teams: [
        { team_id: 'alpha', token: TOKENS.teamA },
        { team_id: 'beta', token: TOKENS.teamB },
      ],
      deployments: deployments || [
        { deployment_id: 'd1', team_id: 'alpha', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
        { deployment_id: 'd2', team_id: 'beta', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      ],
    },
  });
  if (res.status !== 204) {
    throw new Error(`resetBasic failed: ${res.status} ${res.text}`);
  }
}
