import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { TOKENS, resetBasic, startTestServer } from './helpers.js';

test('Part 3: as_of end-of-day semantics across deployments, exposures (via/version/reopen), summary & check order', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv, [
      { deployment_id: 'd1', team_id: 'alpha', criticality: 2, windows: [1, 3] },
      { deployment_id: 'd2', team_id: 'beta', criticality: 4, windows: [2, 4] },
    ]);

    // Releases on day 0
    const rels = [
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'libz', version: '1.0.1', day: 0 },
      { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 0 },
      { ecosystem: 'wren', package: 'api', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }] },
    ];
    for (let i = 0; i < rels.length; i++) {
      assert.equal((await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `r-${i}`, body: rels[i] })).status, 201);
    }

    // Day 0: change criticality twice on same day (2 -> 3 -> 5); end of day 0 must be 5!
    assert.equal(
      (await srv.req('POST', '/deployments/d1/changes', { token: TOKENS.ops, idemKey: 'c0a', body: { day: 0, criticality: 3 } })).status,
      200
    );
    assert.equal(
      (await srv.req('POST', '/deployments/d1/changes', { token: TOKENS.ops, idemKey: 'c0b', body: { day: 0, criticality: 5 } })).status,
      200
    );

    // Day 2: scan d1 with {libz 1.0.0, api 1.0.0}
    assert.equal(
      (
        await srv.req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's2',
          body: {
            day: 2,
            packages: [
              { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
              { ecosystem: 'wren', package: 'api', version: '1.0.0' },
            ],
          },
        })
      ).status,
      200
    );

    // Day 2: publish advisory A1 on libz < 1.1.0 (severity 90 -> SLA 14 days -> fix_by = 16)
    assert.equal(
      (
        await srv.req('POST', '/advisories', {
          token: TOKENS.feed,
          idemKey: 'adv1',
          body: {
            advisory_id: 'A1',
            ecosystem: 'wren',
            package: 'libz',
            ranges: [{ introduced: null, fixed: '1.1.0' }],
            severity: 90,
            likelihood: 300,
            day: 2,
          },
        })
      ).status,
      201
    );

    // Day 4: scan d1 updates libz to 1.0.1 (STILL vulnerable!) and drops api (so via becomes ["libz"])
    assert.equal(
      (
        await srv.req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's4',
          body: { day: 4, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.1' }] },
        })
      ).status,
      200
    );

    // Day 5: same-day close AND reopen on d1!
    // First scan closes A1 (libz 1.1.0), second scan reopens A1 (libz 1.0.0 -> new opened_day=5, fix_by=19)
    assert.equal(
      (
        await srv.req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's5a',
          body: { day: 5, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.1.0' }] },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await srv.req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's5b',
          body: { day: 5, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
        })
      ).status,
      200
    );

    // Day 6: same-day open + close on d2 -> NOT open at end of day 6!
    assert.equal(
      (
        await srv.req('POST', '/deployments/d2/scans', {
          token: TOKENS.scanner,
          idemKey: 's6a',
          body: { day: 6, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await srv.req('POST', '/deployments/d2/scans', {
          token: TOKENS.scanner,
          idemKey: 's6b',
          body: { day: 6, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.1.0' }] },
        })
      ).status,
      200
    );

    // Day 8: change d1 criticality 5 -> 1 and windows -> [0, 6]; mark A1 exploited on day 10
    assert.equal(
      (await srv.req('POST', '/deployments/d1/changes', { token: TOKENS.ops, idemKey: 'c8', body: { day: 8, criticality: 1, windows: [6, 0] } })).status,
      200
    );
    assert.equal(
      (await srv.req('POST', '/advisories/A1/exploited', { token: TOKENS.feed, idemKey: 'exp10', body: { day: 10 } })).status,
      200
    );

    // Day 20: advance highest_day to 20 (via plan) so day 20 is overdue (> fix_by=19)
    assert.equal(
      (await srv.req('POST', '/plans', { token: TOKENS.ops, idemKey: 'p20', body: { day: 20, slots: 0 } })).status,
      201
    );

    // --- Check GET /deployments/d1?as_of=... ---
    let r = await srv.req('GET', '/deployments/d1?as_of=0', { token: TOKENS.teamA });
    assert.equal(r.status, 200);
    assert.equal(r.json.deployment.criticality, 5);
    assert.deepEqual(r.json.deployment.windows, [1, 3]);
    assert.deepEqual(r.json.deployment.packages, []);
    assert.equal(r.json.deployment.last_scan_day, null);

    r = await srv.req('GET', '/deployments/d1?as_of=3', { token: TOKENS.teamA });
    assert.equal(r.status, 200);
    assert.equal(r.json.deployment.last_scan_day, 2);
    assert.equal(r.json.deployment.packages.length, 2);

    r = await srv.req('GET', '/deployments/d1?as_of=8', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.equal(r.json.deployment.criticality, 1);
    assert.deepEqual(r.json.deployment.windows, [0, 6]);
    assert.equal(r.json.deployment.last_scan_day, 5);

    // --- Check GET /exposures?as_of=... ---
    // Day 1: no exposures yet
    r = await srv.req('GET', '/exposures?as_of=1', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.exposures, []);

    // Day 3: A1 open on d1 (opened_day=2, fix_by=9, version=1.0.0, via=['api'], exploited=false, overdue=false)
    r = await srv.req('GET', '/exposures?as_of=3', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.equal(r.json.exposures.length, 1);
    assert.deepEqual(r.json.exposures[0], {
      deployment_id: 'd1',
      advisory_id: 'A1',
      ecosystem: 'wren',
      package: 'libz',
      version: '1.0.0',
      via: ['api'],
      opened_day: 2,
      fix_by: 9,
      exploited: false,
      overdue: false,
    });
    // Team B sees 0 exposures at as_of=3; Team A sees 1
    assert.equal((await srv.req('GET', '/exposures?as_of=3', { token: TOKENS.teamB })).json.exposures.length, 0);
    assert.equal((await srv.req('GET', '/exposures?as_of=3', { token: TOKENS.teamA })).json.exposures.length, 1);

    // Day 4: same exposure interval (opened_day=2), version updated to 1.0.1, via changed to ['libz']!
    r = await srv.req('GET', '/exposures?as_of=4', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.equal(r.json.exposures.length, 1);
    assert.equal(r.json.exposures[0].opened_day, 2);
    assert.equal(r.json.exposures[0].version, '1.0.1');
    assert.deepEqual(r.json.exposures[0].via, ['libz']);

    // Day 5: reopened interval (opened_day=5, fix_by=12, version=1.0.0, via=['libz'])
    r = await srv.req('GET', '/exposures?as_of=5', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.equal(r.json.exposures.length, 1);
    assert.equal(r.json.exposures[0].opened_day, 5);
    assert.equal(r.json.exposures[0].fix_by, 12);
    assert.equal(r.json.exposures[0].version, '1.0.0');

    // Day 6: d2 opened+closed same day -> NOT open at end of day 6; only d1 open!
    r = await srv.req('GET', '/exposures?as_of=6', { token: TOKENS.ops });
    assert.equal(r.status, 200);
    assert.equal(r.json.exposures.length, 1);
    assert.equal(r.json.exposures[0].deployment_id, 'd1');

    // Day 9 vs Day 10: exploited flips from false -> true
    r = await srv.req('GET', '/exposures?as_of=9', { token: TOKENS.ops });
    assert.equal(r.json.exposures[0].exploited, false);
    r = await srv.req('GET', '/exposures?as_of=10', { token: TOKENS.ops });
    assert.equal(r.json.exposures[0].exploited, true);
    assert.equal(r.json.exposures[0].overdue, false);

    // Day 20: overdue becomes true (20 > 19)
    r = await srv.req('GET', '/exposures?as_of=20', { token: TOKENS.ops });
    assert.equal(r.json.exposures[0].overdue, true);
    assert.equal(r.json.exposures[0].exploited, true);

    // --- Check GET /summary?as_of=... ---
    // Day 3: crit=5, sev=90, not exploited, not overdue -> risk = 450
    assert.deepEqual((await srv.req('GET', '/summary?as_of=3', { token: TOKENS.ops })).json, {
      day: 3,
      open_exposures: 1,
      overdue: 0,
      exploited_open: 0,
      risk: 450,
    });
    // Day 9: crit=1 (changed day 8), sev=90 -> risk = 90
    assert.deepEqual((await srv.req('GET', '/summary?as_of=9', { token: TOKENS.ops })).json, {
      day: 9,
      open_exposures: 1,
      overdue: 0,
      exploited_open: 0,
      risk: 90,
    });
    // Day 10: crit=1, sev=90, exploited (10x) -> risk = 900
    assert.deepEqual((await srv.req('GET', '/summary?as_of=10', { token: TOKENS.ops })).json, {
      day: 10,
      open_exposures: 1,
      overdue: 0,
      exploited_open: 1,
      risk: 900,
    });
    // Day 20: crit=1, sev=90, exploited (10x), overdue (5x) -> risk = 4500
    assert.deepEqual((await srv.req('GET', '/summary?as_of=20', { token: TOKENS.ops })).json, {
      day: 20,
      open_exposures: 1,
      overdue: 1,
      exploited_open: 1,
      risk: 4500,
    });

    // --- Check Validation & Exact Check Order ---
    // 1. GET /deployments/{id}: 404 before 422 as_of!
    r = await srv.req('GET', '/deployments/nonexistent?as_of=99999', { token: TOKENS.ops });
    assert.equal(r.status, 404);
    r = await srv.req('GET', '/deployments/d2?as_of=99999', { token: TOKENS.teamA }); // wrong team -> 404 before 422!
    assert.equal(r.status, 404);
    r = await srv.req('GET', '/deployments/d1?as_of=21', { token: TOKENS.teamA });
    assert.equal(r.status, 422);
    r = await srv.req('GET', '/deployments/d1?as_of=-1', { token: TOKENS.teamA });
    assert.equal(r.status, 422);
    r = await srv.req('GET', '/deployments/d1?as_of=01', { token: TOKENS.teamA });
    assert.equal(r.status, 422);

    // 2. GET /exposures: 422 as_of checked BEFORE 404 deployment_id, and AFTER limit/after!
    r = await srv.req('GET', '/exposures?deployment_id=nonexistent&as_of=99999', { token: TOKENS.ops });
    assert.equal(r.status, 422);
    r = await srv.req('GET', '/exposures?limit=0&as_of=99999', { token: TOKENS.ops });
    assert.equal(r.status, 422);
    assert.match(r.json.error.message, /limit/i);
    r = await srv.req('GET', '/exposures?after=badcursor&as_of=99999', { token: TOKENS.ops });
    assert.equal(r.status, 422);
    assert.match(r.json.error.message, /after/i);

    // 3. GET /summary: 403 before 422 as_of!
    r = await srv.req('GET', '/summary?as_of=99999', { token: TOKENS.teamA });
    assert.equal(r.status, 403);
    r = await srv.req('GET', '/summary?as_of=21', { token: TOKENS.ops });
    assert.equal(r.status, 422);
  } finally {
    await srv.close();
  }
});

test('Part 3: Live Stage 2 -> Stage 3 state takeover (min_as_of_day, last_scan_day, verbatim idempotency)', async () => {
  const s2StoreMod = await import(
    pathToFileURL(path.resolve('..', 'stage-2', 'src', 'store.js')).href
  );
  const s2ServerMod = await import(
    pathToFileURL(path.resolve('..', 'stage-2', 'src', 'server.js')).href
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-s2-takeover-'));
  const s2Store = new s2StoreMod.ExposureStore(path.join(tmpDir, 's2.db'));
  const s2Server = s2ServerMod.createAppServer(s2Store);
  await new Promise((resolve) => s2Server.listen(0, '127.0.0.1', resolve));
  const s2Url = `http://127.0.0.1:${s2Server.address().port}`;

  const s3Srv = await startTestServer();
  try {
    const s2Req = async (method, urlPath, { token, idemKey, body } = {}) => {
      const headers = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (idemKey) headers['Idempotency-Key'] = idemKey;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetch(`${s2Url}${urlPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    };

    // Populate live Stage 2 server up to highest_day = 5 (with scan on day 2!)
    assert.equal(
      (
        await s2Req('POST', '/_test/reset', {
          body: {
            feed_token: TOKENS.feed,
            scanner_token: TOKENS.scanner,
            ops_token: TOKENS.ops,
            teams: [{ team_id: 'alpha', token: TOKENS.teamA }],
            deployments: [{ deployment_id: 'd1', team_id: 'alpha', criticality: 4, windows: [1, 3, 5] }],
          },
        })
      ).status,
      204
    );

    const s2RelRes = await s2Req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's2-rel-1',
      body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 },
    });
    assert.equal(s2RelRes.status, 201);
    assert.equal('requires' in s2RelRes.json.release, false); // Stage 2 response has NO requires key

    assert.equal(
      (
        await s2Req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's2-scan-2',
          body: { day: 2, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
        })
      ).status,
      200
    );

    assert.equal(
      (
        await s2Req('POST', '/advisories', {
          token: TOKENS.feed,
          idemKey: 's2-adv-5',
          body: {
            advisory_id: 'ADV-S2',
            ecosystem: 'wren',
            package: 'libz',
            ranges: [{ introduced: null, fixed: '2.0.0' }],
            severity: 60,
            likelihood: 200,
            day: 5,
          },
        })
      ).status,
      201
    );

    // Also record a Stage-2 refusal in idempotency (stale_time)
    const s2Refusal = await s2Req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's2-stale-refusal',
      body: { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 1 },
    });
    assert.equal(s2Refusal.status, 409);
    assert.equal(s2Refusal.json.error.code, 'stale_time');

    // Export from Stage 2 and import into Stage 3
    const s2Export = await s2Req('GET', '/_test/export');
    assert.equal(s2Export.status, 200);
    assert.equal(s2Export.json.format, 'exposure-stage2-state-v1');

    const impRes = await s3Srv.req('POST', '/_test/import', { body: s2Export.json });
    assert.equal(impRes.status, 204);

    // Verify as_of < imported.highest_day (5) returns 422 on all 3 endpoints!
    assert.equal((await s3Srv.req('GET', '/summary?as_of=4', { token: TOKENS.ops })).status, 422);
    assert.equal((await s3Srv.req('GET', '/exposures?as_of=4', { token: TOKENS.ops })).status, 422);
    assert.equal((await s3Srv.req('GET', '/deployments/d1?as_of=4', { token: TOKENS.ops })).status, 422);

    // Verify as_of === 5 works and preserves exact last_scan_day = 2 and computes via: ['libz']!
    const dep5 = await s3Srv.req('GET', '/deployments/d1?as_of=5', { token: TOKENS.ops });
    assert.equal(dep5.status, 200);
    assert.equal(dep5.json.deployment.last_scan_day, 2);
    assert.equal(dep5.json.deployment.criticality, 4);

    const exp5 = await s3Srv.req('GET', '/exposures?as_of=5', { token: TOKENS.ops });
    assert.equal(exp5.status, 200);
    assert.equal(exp5.json.exposures.length, 1);
    assert.deepEqual(exp5.json.exposures[0].via, ['libz']);

    // Verify pre-export Stage-2 idempotency keys replay VERBATIM (including no `requires` key on Stage 2 release replay!)
    const replayRel = await s3Srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's2-rel-1',
      body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 },
    });
    assert.equal(replayRel.status, 201);
    assert.deepEqual(replayRel.json, s2RelRes.json);

    const replayRefusal = await s3Srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's2-stale-refusal',
      body: { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 1 },
    });
    assert.equal(replayRefusal.status, 409);
    assert.deepEqual(replayRefusal.json, s2Refusal.json);

    // Continue on Stage 3 at day 6 and verify Stage 3 export -> import roundtrip + tamper 422
    assert.equal(
      (await s3Srv.req('POST', '/deployments/d1/changes', { token: TOKENS.ops, idemKey: 's3-c6', body: { day: 6, criticality: 2 } })).status,
      200
    );
    assert.equal((await s3Srv.req('GET', '/deployments/d1?as_of=5', { token: TOKENS.ops })).json.deployment.criticality, 4);
    assert.equal((await s3Srv.req('GET', '/deployments/d1?as_of=6', { token: TOKENS.ops })).json.deployment.criticality, 2);

    const s3Export = await s3Srv.req('GET', '/_test/export');
    assert.equal(s3Export.status, 200);
    assert.equal(s3Export.json.format, 'exposure-stage3-state-v1');
    assert.equal(s3Export.json.state.min_as_of_day, 5);

    // Tamper check -> 422 without mutating state
    const tampered = structuredClone(s3Export.json);
    tampered.state.highest_day = 99;
    assert.equal((await s3Srv.req('POST', '/_test/import', { body: tampered })).status, 422);
    assert.equal((await s3Srv.req('GET', '/summary', { token: TOKENS.ops })).json.day, 6);

    // Clean Stage 3 re-import preserves min_as_of_day = 5 and day-5 vs day-6 history!
    const s3Srv2 = await startTestServer();
    try {
      assert.equal((await s3Srv2.req('POST', '/_test/import', { body: s3Export.json })).status, 204);
      assert.equal((await s3Srv2.req('GET', '/deployments/d1?as_of=4', { token: TOKENS.ops })).status, 422);
      assert.equal((await s3Srv2.req('GET', '/deployments/d1?as_of=5', { token: TOKENS.ops })).json.deployment.criticality, 4);
      assert.equal((await s3Srv2.req('GET', '/deployments/d1?as_of=6', { token: TOKENS.ops })).json.deployment.criticality, 2);
    } finally {
      await s3Srv2.close();
    }
  } finally {
    await s3Srv.close();
    await new Promise((resolve) => s2Server.close(resolve));
    s2Store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Part 3: Live Stage 1 -> Stage 3 state takeover', async () => {
  const s1StoreMod = await import(
    pathToFileURL(path.resolve('..', 'stage-1', 'src', 'store.js')).href
  );
  const s1ServerMod = await import(
    pathToFileURL(path.resolve('..', 'stage-1', 'src', 'server.js')).href
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-s1-takeover-'));
  const s1Store = new s1StoreMod.ExposureStore(path.join(tmpDir, 's1.db'));
  const s1Server = s1ServerMod.createAppServer(s1Store);
  await new Promise((resolve) => s1Server.listen(0, '127.0.0.1', resolve));
  const s1Url = `http://127.0.0.1:${s1Server.address().port}`;

  const s3Srv = await startTestServer();
  try {
    const s1Req = async (method, urlPath, { token, idemKey, body } = {}) => {
      const headers = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (idemKey) headers['Idempotency-Key'] = idemKey;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetch(`${s1Url}${urlPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    };

    assert.equal(
      (
        await s1Req('POST', '/_test/reset', {
          body: {
            feed_token: TOKENS.feed,
            scanner_token: TOKENS.scanner,
            ops_token: TOKENS.ops,
            teams: [{ team_id: 'alpha', token: TOKENS.teamA }],
            deployments: [{ deployment_id: 'd1', team_id: 'alpha', criticality: 3, windows: [0, 2, 4] }],
          },
        })
      ).status,
      204
    );
    const s1Rel = await s1Req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's1-rel',
      body: { package: 'openssl', version: '1.0.0', day: 3 },
    });
    assert.equal(s1Rel.status, 201);
    assert.equal(
      (
        await s1Req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's1-scan',
          body: { day: 3, packages: [{ package: 'openssl', version: '1.0.0' }] },
        })
      ).status,
      200
    );

    const s1Export = await s1Req('GET', '/_test/export');
    assert.equal(s1Export.status, 200);
    assert.equal(s1Export.json.format, 'exposure-stage1-state-v1');

    assert.equal((await s3Srv.req('POST', '/_test/import', { body: s1Export.json })).status, 204);
    assert.equal((await s3Srv.req('GET', '/summary?as_of=2', { token: TOKENS.ops })).status, 422);
    assert.equal((await s3Srv.req('GET', '/summary?as_of=3', { token: TOKENS.ops })).status, 200);
    const dep = await s3Srv.req('GET', '/deployments/d1?as_of=3', { token: TOKENS.ops });
    assert.deepEqual(dep.json.deployment.packages, [
      { ecosystem: 'plain', package: 'openssl', version: '1.0.0' },
    ]);
    // Replay Stage-1 idempotency key verbatim
    const replay = await s3Srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 's1-rel',
      body: { package: 'openssl', version: '1.0.0', day: 3 },
    });
    assert.equal(replay.status, 201);
    assert.deepEqual(replay.json, s1Rel.json);
  } finally {
    await s3Srv.close();
    await new Promise((resolve) => s1Server.close(resolve));
    s1Store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
