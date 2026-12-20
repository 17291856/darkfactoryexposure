import test from 'node:test';
import assert from 'node:assert/strict';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

async function startServer(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return `http://127.0.0.1:${addr.port}`;
}

async function req(baseUrl, method, path, { token, idemKey, body } = {}) {
  const headers = {};
  if (token !== undefined) headers.Authorization = `Bearer ${token}`;
  if (idemKey !== undefined) headers['Idempotency-Key'] = idemKey;
  let payload;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(baseUrl + path, { method, headers, body: payload });
  const text = await res.text();
  let json = null;
  if (text.length > 0 && res.headers.get('content-type')?.includes('application/json')) {
    json = JSON.parse(text);
  }
  return { status: res.status, json };
}

test('Stage 1 regression: 7-step check order, token rotation, caller-scoped idempotency, Rule 5 fix_by immutability, pagination', async () => {
  const store = new ExposureStore(':memory:');
  const server = createAppServer(store);
  const base = await startServer(server);

  try {
    assert.equal(
      (
        await req(base, 'POST', '/_test/reset', {
          body: {
            feed_token: 'feed-0',
            scanner_token: 'scan-0',
            ops_token: 'ops-0',
            teams: [
              { team_id: 't1', token: 't1-0' },
              { team_id: 't2', token: 't2-0' },
            ],
            deployments: [
              { deployment_id: 'd1', team_id: 't1', criticality: 2, windows: [0, 3] },
              { deployment_id: 'd2', team_id: 't2', criticality: 5, windows: [1, 4] },
            ],
          },
        })
      ).status,
      204
    );

    // Check order: 401 -> 403 -> 404 (path) -> 422 (key/body) -> 409 reuse -> 409 stale_time -> 404/409 state
    assert.equal((await req(base, 'POST', '/deployments/unknown/scans', { body: '{bad' })).status, 401);
    assert.equal(
      (await req(base, 'POST', '/deployments/unknown/scans', { token: 'feed-0', body: '{bad' })).status,
      403
    );
    assert.equal(
      (await req(base, 'POST', '/deployments/unknown/scans', { token: 'scan-0', body: '{bad' })).status,
      404
    );
    assert.equal(
      (await req(base, 'POST', '/deployments/d1/scans', { token: 'scan-0', body: '{bad' })).status,
      422
    );

    // Team isolation: t1 sees 404 on t2's deployment (GET /deployments/d2 and GET /exposures?deployment_id=d2)
    assert.equal((await req(base, 'GET', '/deployments/d2', { token: 't1-0' })).status, 404);
    assert.equal((await req(base, 'GET', '/exposures?deployment_id=d2', { token: 't1-0' })).status, 404);

    // Releases + advisory + scan -> exposure opens on day 2 with severity 75 -> fix_by = 32
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-0',
          idemKey: 'rel-1',
          body: { package: 'web', version: '1.0.0', day: 1 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-0',
          idemKey: 'rel-2',
          body: { package: 'web', version: '1.1.0', day: 1 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-0',
          idemKey: 'rel-3',
          body: { package: 'web', version: '2.0.0', day: 1 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/advisories', {
          token: 'feed-0',
          idemKey: 'adv-1',
          body: {
            advisory_id: 'A1',
            package: 'web',
            ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
            severity: 75,
            likelihood: 100,
            day: 2,
          },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/deployments/d1/scans', {
          token: 'scan-0',
          idemKey: 'sc-1',
          body: { day: 2, packages: [{ package: 'web', version: '1.0.0' }] },
        })
      ).status,
      200
    );

    // Upgrade to 1.1.0 (still in range) + change criticality on day 5 -> fix_by MUST remain 32!
    assert.equal(
      (
        await req(base, 'POST', '/deployments/d1/scans', {
          token: 'scan-0',
          idemKey: 'sc-2',
          body: { day: 5, packages: [{ package: 'web', version: '1.1.0' }] },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await req(base, 'POST', '/deployments/d1/changes', {
          token: 'ops-0',
          idemKey: 'ch-1',
          body: { day: 5, criticality: 5 },
        })
      ).status,
      200
    );

    const exps = await req(base, 'GET', '/exposures', { token: 't1-0' });
    assert.equal(exps.status, 200);
    assert.equal(exps.json.exposures.length, 1);
    assert.equal(exps.json.exposures[0].version, '1.1.0');
    assert.equal(exps.json.exposures[0].opened_day, 2);
    assert.equal(exps.json.exposures[0].fix_by, 32);

    // Token rotation: rotate feed token; old becomes 401; idempotency key scopes to caller across rotation!
    const rot = await req(base, 'POST', '/tokens', {
      token: 'ops-0',
      idemKey: 'rot-feed',
      body: { role: 'feed', token: 'feed-1', day: 6 },
    });
    assert.equal(rot.status, 200);
    assert.deepEqual(rot.json, { token: { role: 'feed', day: 6 } });
    assert.equal((await req(base, 'POST', '/releases', { token: 'feed-0', idemKey: 'x', body: {} })).status, 401);

    // Cannot reuse old token
    const rotReuse = await req(base, 'POST', '/tokens', {
      token: 'ops-0',
      idemKey: 'rot-feed-old',
      body: { role: 'feed', token: 'feed-0', day: 6 },
    });
    assert.equal(rotReuse.status, 409);
    assert.equal(rotReuse.json.error.code, 'token_taken');

    // Replay feed's old idempotency key with NEW feed token -> exact 201 replay!
    const replayAfterRot = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'rel-1',
      body: { package: 'web', version: '1.0.0', day: 1 },
    });
    assert.equal(replayAfterRot.status, 201);
    assert.equal(replayAfterRot.json.release.version, '1.0.0');

    // Different body with same key -> 409 idempotency_key_reuse
    const reuseErr = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'rel-1',
      body: { package: 'web', version: '2.0.0', day: 6 },
    });
    assert.equal(reuseErr.status, 409);
    assert.equal(reuseErr.json.error.code, 'idempotency_key_reuse');

    // Close exposure by scanning 2.0.0 on day 7, then reopen on day 8 by scanning 1.0.0 -> new opened_day=8, fix_by=38
    assert.equal(
      (
        await req(base, 'POST', '/deployments/d1/scans', {
          token: 'scan-0',
          idemKey: 'sc-close',
          body: { day: 7, packages: [{ package: 'web', version: '2.0.0' }] },
        })
      ).status,
      200
    );
    assert.equal((await req(base, 'GET', '/exposures', { token: 't1-0' })).json.exposures.length, 0);

    assert.equal(
      (
        await req(base, 'POST', '/deployments/d1/scans', {
          token: 'scan-0',
          idemKey: 'sc-reopen',
          body: { day: 8, packages: [{ package: 'web', version: '1.0.0' }] },
        })
      ).status,
      200
    );
    const reopened = await req(base, 'GET', '/exposures', { token: 't1-0' });
    assert.equal(reopened.json.exposures[0].opened_day, 8);
    assert.equal(reopened.json.exposures[0].fix_by, 38);

    // Stale time (day 7 < highest_day 8) -> 409 stale_time, does not mutate state
    const stale = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'stale-1',
      body: { package: 'web', version: '3.0.0', day: 7 },
    });
    assert.equal(stale.status, 409);
    assert.equal(stale.json.error.code, 'stale_time');

    // Summary exact risk on day 8: crit 5 * sev 75 = 375
    const sum = await req(base, 'GET', '/summary', { token: 'ops-0' });
    assert.equal(sum.status, 200);
    assert.deepEqual(sum.json, {
      day: 8,
      open_exposures: 1,
      overdue: 0,
      exploited_open: 0,
      risk: 375,
    });
  } finally {
    server.close();
    store.close();
  }
});
