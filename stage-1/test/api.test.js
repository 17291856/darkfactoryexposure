import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

function startTestServer() {
  const store = new ExposureStore(':memory:');
  const server = createAppServer(store);
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        store,
        server,
        baseUrl: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((res) => {
            server.close(() => {
              store.close();
              res();
            });
          }),
      });
    });
  });
}

async function reqJson(baseUrl, method, path, { token, idemKey, body, rawBody, extraHeaders } = {}) {
  const headers = { ...(extraHeaders || {}) };
  if (token !== undefined) headers.Authorization = `Bearer ${token}`;
  if (idemKey !== undefined) headers['Idempotency-Key'] = idemKey;
  let payload;
  if (rawBody !== undefined) {
    payload = rawBody;
    headers['Content-Type'] = 'application/json';
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(`${baseUrl}${path}`, { method, headers, body: payload });
  const text = await resp.text();
  const json = text.length > 0 ? JSON.parse(text) : null;
  return { status: resp.status, body: json };
}

function rawHttpRequest(port, method, path, headerList, bodyStr = '') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    for (const [k, v] of headerList) {
      req.setHeader(k, v);
    }
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

const BASE_RESET = {
  teams: [
    { team_id: 't1', token: 'tok_t1' },
    { team_id: 't2', token: 'tok_t2' },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [3, 0] },
    { deployment_id: 'd2', team_id: 't2', criticality: 5, windows: [1, 4] },
  ],
  feed_token: 'tok_feed',
  scanner_token: 'tok_scanner',
  ops_token: 'tok_ops',
};

test('Full Stage 1 API contract: health, reset, auth, check order, exposures, pagination, tokens, changes, summary, idempotency, export/import', async () => {
  const app = await startTestServer();
  try {
    // 1. Health & unauthenticated behavior before reset
    let r = await reqJson(app.baseUrl, 'GET', '/health');
    assert.equal(r.status, 200);
    r = await reqJson(app.baseUrl, 'GET', '/summary');
    assert.equal(r.status, 401);
    assert.equal(r.body.error.code, 'unauthenticated');

    // 2. Reset
    r = await reqJson(app.baseUrl, 'POST', '/_test/reset', { body: BASE_RESET });
    assert.equal(r.status, 204);

    // Invalid reset changes nothing
    r = await reqJson(app.baseUrl, 'POST', '/_test/reset', {
      body: { ...BASE_RESET, extra_field: true },
    });
    assert.equal(r.status, 422);
    assert.equal(r.body.error.code, 'validation_failed');

    // Check windows sorted & last_scan_day null
    r = await reqJson(app.baseUrl, 'GET', '/deployments/d1', { token: 'tok_t1' });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.deployment, {
      deployment_id: 'd1',
      team_id: 't1',
      criticality: 3,
      windows: [0, 3],
      packages: [],
      last_scan_day: null,
    });

    // Cross-team deployment is 404 (NOT 403!)
    r = await reqJson(app.baseUrl, 'GET', '/deployments/d2', { token: 'tok_t1' });
    assert.equal(r.status, 404);
    assert.equal(r.body.error.code, 'not_found');

    // Ops can read both deployments
    r = await reqJson(app.baseUrl, 'GET', '/deployments/d2', { token: 'tok_ops' });
    assert.equal(r.status, 200);
    assert.equal(r.body.deployment.deployment_id, 'd2');

    // 3. Strict 7-step check order:
    // Step 1 (401) beats Step 2/3/4 even with bad JSON & unknown path
    r = await reqJson(app.baseUrl, 'POST', '/deployments/unknown/scans', {
      token: 'bad_tok',
      rawBody: '{not json',
    });
    assert.equal(r.status, 401);

    // Step 2 (403) beats Step 3 (404) & Step 4 (422)
    r = await reqJson(app.baseUrl, 'POST', '/deployments/unknown/scans', {
      token: 'tok_feed',
      rawBody: '{not json',
    });
    assert.equal(r.status, 403);
    assert.equal(r.body.error.code, 'forbidden');

    // Step 3 (404) beats Step 4 (422)
    r = await reqJson(app.baseUrl, 'POST', '/deployments/unknown/scans', {
      token: 'tok_scanner',
      rawBody: '{not json',
    });
    assert.equal(r.status, 404);
    assert.equal(r.body.error.code, 'not_found');

    // Duplicate Idempotency-Key header -> 422
    const { port } = app.server.address();
    const dupHdr = await rawHttpRequest(
      port,
      'POST',
      '/releases',
      [
        ['Authorization', 'Bearer tok_feed'],
        ['Idempotency-Key', ['k1', 'k2']],
        ['Content-Type', 'application/json'],
      ],
      JSON.stringify({ package: 'libz', version: '1.0.0', day: 0 })
    );
    assert.equal(dupHdr.status, 422);
    assert.equal(dupHdr.body.error.code, 'validation_failed');

    // 4. Releases (s6)
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-1',
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.equal(r.status, 201);
    assert.deepEqual(r.body, { release: { package: 'libz', version: '1.0.0', day: 0 } });

    // Replay same key with reordered JSON keys -> exact 201 replay
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-1',
      rawBody: '{"day":0,"version":"1.0.0","package":"libz"}',
    });
    assert.equal(r.status, 201);

    // Same key different body -> 409 idempotency_key_reuse
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-1',
      body: { package: 'libz', version: '1.1.0', day: 0 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'idempotency_key_reuse');

    // Duplicate release with new key -> 409 already_released (and refusal recorded under key!)
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-dup',
      body: { package: 'libz', version: '1.0.0', day: 5 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'already_released');
    // Highest day must NOT have risen to 5!
    r = await reqJson(app.baseUrl, 'GET', '/summary', { token: 'tok_ops' });
    assert.equal(r.body.day, 0);

    // Publish 1.1.0 and 1.2.0 on day 1
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-2',
      body: { package: 'libz', version: '1.1.0', day: 1 },
    });
    assert.equal(r.status, 201);
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-3',
      body: { package: 'libz', version: '1.2.0', day: 2 },
    });
    assert.equal(r.status, 201);

    // Step 5 (replay) checked BEFORE Step 6 (stale_time): retry rel-1 (day 0 < highest 2) replays 201!
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-1',
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.equal(r.status, 201);

    // New key with day 1 (< 2) -> 409 stale_time, recorded under key!
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-stale',
      body: { package: 'libz', version: '1.3.0', day: 1 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'stale_time');
    // Reusing rel-stale with different body (day 2) -> 409 idempotency_key_reuse!
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'rel-stale',
      body: { package: 'libz', version: '1.3.0', day: 2 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'idempotency_key_reuse');

    // 5. Advisories & Scans & Exposure Lifecycle (s7, s8, s9)
    // Publish advisory A1 on day 3 (severity 75 -> SLA +30)
    r = await reqJson(app.baseUrl, 'POST', '/advisories', {
      token: 'tok_feed',
      idemKey: 'adv-1',
      body: {
        advisory_id: 'A1',
        package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
        severity: 75,
        likelihood: 120,
        day: 3,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.body.advisory.published_day, 3);
    assert.equal(r.body.advisory.exploited_day, null);

    // Scan d1 with unknown release -> 409 unknown_release, changes nothing
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-bad',
      body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'unknown_release');

    // Scan d1 on day 4 with libz@1.0.0 -> opens A1 with opened_day=4, fix_by=34
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-1',
      body: { day: 4, packages: [{ package: 'libz', version: '1.0.0' }] },
    });
    assert.equal(r.status, 200);
    assert.equal(r.body.deployment.last_scan_day, 4);

    // Scan d2 on day 4 with libz@1.0.0 -> opens A1 on d2 too
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d2/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-2',
      body: { day: 4, packages: [{ package: 'libz', version: '1.0.0' }] },
    });
    assert.equal(r.status, 200);

    // Scan d1 on day 6 moving to 1.1.0 (STILL inside [1.0.0, 1.2.0)) -> SAME exposure, opened_day=4, fix_by=34, version=1.1.0!
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-3',
      body: { day: 6, packages: [{ package: 'libz', version: '1.1.0' }] },
    });
    assert.equal(r.status, 200);

    r = await reqJson(app.baseUrl, 'GET', '/exposures', { token: 'tok_t1' });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, {
      exposures: [
        {
          deployment_id: 'd1',
          advisory_id: 'A1',
          package: 'libz',
          version: '1.1.0',
          opened_day: 4,
          fix_by: 34,
          exploited: false,
          overdue: false,
        },
      ],
      has_more: false,
    });

    // Team t1 cannot filter GET /exposures by d2 -> 404
    r = await reqJson(app.baseUrl, 'GET', '/exposures?deployment_id=d2', { token: 'tok_t1' });
    assert.equal(r.status, 404);

    // Ops pagination with limit=1 and after=d1/A1
    r = await reqJson(app.baseUrl, 'GET', '/exposures?limit=1', { token: 'tok_ops' });
    assert.equal(r.status, 200);
    assert.equal(r.body.exposures.length, 1);
    assert.equal(r.body.exposures[0].deployment_id, 'd1');
    assert.equal(r.body.has_more, true);

    r = await reqJson(app.baseUrl, 'GET', '/exposures?limit=1&after=d1/A1', { token: 'tok_ops' });
    assert.equal(r.status, 200);
    assert.equal(r.body.exposures.length, 1);
    assert.equal(r.body.exposures[0].deployment_id, 'd2');
    assert.equal(r.body.has_more, false);

    // Invalid after / limit -> 422
    r = await reqJson(app.baseUrl, 'GET', '/exposures?limit=0', { token: 'tok_ops' });
    assert.equal(r.status, 422);
    r = await reqJson(app.baseUrl, 'GET', '/exposures?after=invalid', { token: 'tok_ops' });
    assert.equal(r.status, 422);

    // 6. Token rotation & idempotency preservation across rotation (s5, s12)
    r = await reqJson(app.baseUrl, 'POST', '/tokens', {
      token: 'tok_ops',
      idemKey: 'rot-feed',
      body: { role: 'feed', token: 'tok_feed_v2', day: 8 },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { token: { role: 'feed', day: 8 } });
    // Old token immediately 401
    r = await reqJson(app.baseUrl, 'POST', '/advisories/A1/exploited', {
      token: 'tok_feed',
      idemKey: 'exp-1',
      body: { day: 9 },
    });
    assert.equal(r.status, 401);
    // Reusing old token in rotation -> 409 token_taken
    r = await reqJson(app.baseUrl, 'POST', '/tokens', {
      token: 'tok_ops',
      idemKey: 'rot-reuse-old',
      body: { role: 'feed', token: 'tok_feed', day: 8 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'token_taken');

    // Feed caller keeps old idempotency keys across token rotation!
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed_v2',
      idemKey: 'rel-1',
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.equal(r.status, 201);

    // 7. Mark A1 exploited on day 9; check summary & overdue on day 35
    r = await reqJson(app.baseUrl, 'POST', '/advisories/A1/exploited', {
      token: 'tok_feed_v2',
      idemKey: 'exp-1',
      body: { day: 9 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.body.advisory.exploited_day, 9);

    // Already exploited -> 409 already_exploited
    r = await reqJson(app.baseUrl, 'POST', '/advisories/A1/exploited', {
      token: 'tok_feed_v2',
      idemKey: 'exp-2',
      body: { day: 9 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'already_exploited');

    // Change d1 criticality to 4 on day 35 (does NOT move fix_by=34; now day 35 > 34 -> overdue!)
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/changes', {
      token: 'tok_ops',
      idemKey: 'chg-1',
      body: { day: 35, criticality: 4 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.body.deployment.criticality, 4);

    // Summary on day 35:
    // d1: crit 4 * sev 75 * 10 (exploited) * 5 (overdue: 35>34) = 15000
    // d2: crit 5 * sev 75 * 10 (exploited) * 5 (overdue: 35>34) = 18750
    // Total risk = 33750
    r = await reqJson(app.baseUrl, 'GET', '/summary', { token: 'tok_ops' });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, {
      day: 35,
      open_exposures: 2,
      overdue: 2,
      exploited_open: 2,
      risk: 33750,
    });

    // Close then reopen exposure on d1 -> brand new opened_day & fix_by!
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-close',
      body: { day: 36, packages: [{ package: 'libz', version: '1.2.0' }] },
    });
    assert.equal(r.status, 200);
    r = await reqJson(app.baseUrl, 'GET', '/exposures', { token: 'tok_t1' });
    assert.equal(r.body.exposures.length, 0);

    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 'scan-reopen',
      body: { day: 37, packages: [{ package: 'libz', version: '1.0.0' }] },
    });
    assert.equal(r.status, 200);
    r = await reqJson(app.baseUrl, 'GET', '/exposures', { token: 'tok_t1' });
    assert.equal(r.body.exposures.length, 1);
    assert.equal(r.body.exposures[0].opened_day, 37);
    assert.equal(r.body.exposures[0].fix_by, 67);
    assert.equal(r.body.exposures[0].overdue, false);

    // 8. Export & Import across separate server instance + tamper rejection (s13)
    const expResp = await reqJson(app.baseUrl, 'GET', '/_test/export');
    assert.equal(expResp.status, 200);
    assert.equal(expResp.body.format, 'exposure-stage1-state-v1');

    // Tampered checksum -> 422, changes nothing
    const tampered = structuredClone(expResp.body);
    tampered.state.highest_day = 999;
    r = await reqJson(app.baseUrl, 'POST', '/_test/import', { body: tampered });
    assert.equal(r.status, 422);
    assert.equal(r.body.error.code, 'validation_failed');

    // Foreign format -> 422
    r = await reqJson(app.baseUrl, 'POST', '/_test/import', { body: { hello: 'world' } });
    assert.equal(r.status, 422);

    // Import into a brand new server instance
    const app2 = await startTestServer();
    try {
      r = await reqJson(app2.baseUrl, 'POST', '/_test/import', { body: expResp.body });
      assert.equal(r.status, 204);

      const expResp2 = await reqJson(app2.baseUrl, 'GET', '/_test/export');
      assert.deepEqual(expResp2.body, expResp.body);

      // Idempotency & rotated token survived transfer!
      r = await reqJson(app2.baseUrl, 'POST', '/releases', {
        token: 'tok_feed_v2',
        idemKey: 'rel-1',
        body: { package: 'libz', version: '1.0.0', day: 0 },
      });
      assert.equal(r.status, 201);
      r = await reqJson(app2.baseUrl, 'POST', '/releases', {
        token: 'tok_feed',
        idemKey: 'rel-new',
        body: { package: 'libz', version: '2.0.0', day: 37 },
      });
      assert.equal(r.status, 401);
    } finally {
      await app2.close();
    }
  } finally {
    await app.close();
  }
});

test('Edge cases: empty scan clearing, dup scan pkg 422, advisory before release, advisory-triggered exposure, team token rotation, unknown team_id 404 replay, changes validation, slots=0 plan, GET /advisories/{id} auth', async () => {
  const app = await startTestServer();
  try {
    let r = await reqJson(app.baseUrl, 'POST', '/_test/reset', { body: BASE_RESET });
    assert.equal(r.status, 204);

    // Advisory for unreleased package is allowed (s7)
    r = await reqJson(app.baseUrl, 'POST', '/advisories', {
      token: 'tok_feed',
      idemKey: 'adv-unrel',
      body: {
        advisory_id: 'A-unrel',
        package: 'unreleased-pkg',
        ranges: [{ introduced: null, fixed: '1.0.0' }],
        severity: 45,
        likelihood: 0,
        day: 0,
      },
    });
    assert.equal(r.status, 201);

    // GET /advisories/{id}: ops allowed, feed/scanner/team -> 403, unknown -> 404
    r = await reqJson(app.baseUrl, 'GET', '/advisories/A-unrel', { token: 'tok_ops' });
    assert.equal(r.status, 200);
    assert.equal(r.body.advisory.advisory_id, 'A-unrel');
    for (const badTok of ['tok_feed', 'tok_scanner', 'tok_t1']) {
      r = await reqJson(app.baseUrl, 'GET', '/advisories/A-unrel', { token: badTok });
      assert.equal(r.status, 403);
    }
    r = await reqJson(app.baseUrl, 'GET', '/advisories/NOPE', { token: 'tok_ops' });
    assert.equal(r.status, 404);

    // Publish release + scan d1 first, THEN publish advisory -> opens exposure on advisory day!
    r = await reqJson(app.baseUrl, 'POST', '/releases', {
      token: 'tok_feed',
      idemKey: 'r-p1',
      body: { package: 'pkg-x', version: '1.0.0', day: 1 },
    });
    assert.equal(r.status, 201);

    // Duplicate package in scan -> 422
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 's-dup',
      body: {
        day: 2,
        packages: [
          { package: 'pkg-x', version: '1.0.0' },
          { package: 'pkg-x', version: '1.0.0' },
        ],
      },
    });
    assert.equal(r.status, 422);

    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 's-1',
      body: { day: 2, packages: [{ package: 'pkg-x', version: '1.0.0' }] },
    });
    assert.equal(r.status, 200);

    // Publish advisory on day 5 (severity 92 -> SLA +7 -> fix_by 12)
    r = await reqJson(app.baseUrl, 'POST', '/advisories', {
      token: 'tok_feed',
      idemKey: 'a-late',
      body: {
        advisory_id: 'A-late',
        package: 'pkg-x',
        ranges: [{ introduced: '1.0.0', fixed: null }],
        severity: 92,
        likelihood: 500,
        day: 5,
      },
    });
    assert.equal(r.status, 201);

    r = await reqJson(app.baseUrl, 'GET', '/exposures', { token: 'tok_t1' });
    assert.equal(r.body.exposures.length, 1);
    assert.equal(r.body.exposures[0].opened_day, 5);
    assert.equal(r.body.exposures[0].fix_by, 12);

    // Empty scan packages: [] clears everything and closes exposure
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/scans', {
      token: 'tok_scanner',
      idemKey: 's-empty',
      body: { day: 6, packages: [] },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.deployment.packages, []);
    r = await reqJson(app.baseUrl, 'GET', '/exposures', { token: 'tok_t1' });
    assert.equal(r.body.exposures.length, 0);

    // Deployment changes validation: neither criticality nor windows -> 422
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/changes', {
      token: 'tok_ops',
      idemKey: 'chg-empty',
      body: { day: 6 },
    });
    assert.equal(r.status, 422);
    // Windows-only update succeeds and sorts windows
    r = await reqJson(app.baseUrl, 'POST', '/deployments/d1/changes', {
      token: 'tok_ops',
      idemKey: 'chg-win',
      body: { day: 6, windows: [6, 2] },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.deployment.windows, [2, 6]);

    // Team token rotation + unknown team_id 404 recorded under idempotency key
    r = await reqJson(app.baseUrl, 'POST', '/tokens', {
      token: 'tok_ops',
      idemKey: 'tok-miss-team',
      body: { team_id: 'no-such-team', token: 'tok_brand_new', day: 6 },
    });
    assert.equal(r.status, 404);
    assert.equal(r.body.error.code, 'not_found');
    // Retry with same key & body replays 404 (even after day advances)
    r = await reqJson(app.baseUrl, 'POST', '/tokens', {
      token: 'tok_ops',
      idemKey: 'tok-rot-t1',
      body: { team_id: 't1', token: 'tok_t1_v2', day: 7 },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { token: { team_id: 't1', day: 7 } });
    // Old team token fails 401, new team token works 200
    r = await reqJson(app.baseUrl, 'GET', '/deployments/d1', { token: 'tok_t1' });
    assert.equal(r.status, 401);
    r = await reqJson(app.baseUrl, 'GET', '/deployments/d1', { token: 'tok_t1_v2' });
    assert.equal(r.status, 200);
    // Replay earlier 404 refusal (day 6 < highest 7) -> still replays 404, NOT 409 stale_time!
    r = await reqJson(app.baseUrl, 'POST', '/tokens', {
      token: 'tok_ops',
      idemKey: 'tok-miss-team',
      body: { team_id: 'no-such-team', token: 'tok_brand_new', day: 6 },
    });
    assert.equal(r.status, 404);

    // Plan with slots: 0 succeeds and blocks duplicate plan on same day
    r = await reqJson(app.baseUrl, 'POST', '/plans', {
      token: 'tok_ops',
      idemKey: 'plan-zero',
      body: { day: 7, slots: 0 },
    });
    assert.equal(r.status, 201);
    assert.deepEqual(r.body, { plan: { day: 7, slots: 0, upgrades: [] } });
    r = await reqJson(app.baseUrl, 'POST', '/plans', {
      token: 'tok_ops',
      idemKey: 'plan-zero-dup',
      body: { day: 7, slots: 5 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'already_planned');
  } finally {
    await app.close();
  }
});
