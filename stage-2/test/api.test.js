import test from 'node:test';
import assert from 'node:assert/strict';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';
import { ExposureStore as Stage1Store } from '../../stage-1/src/store.js';
import { createAppServer as createStage1Server } from '../../stage-1/src/server.js';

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
  return { status: res.status, headers: res.headers, text, json };
}

test('Stage 2 full HTTP contract: ecosystems, order equality, text preservation, yanks, freezes, exposures filter', async () => {
  const store = new ExposureStore(':memory:');
  const server = createAppServer(store);
  const base = await startServer(server);

  try {
    const resetRes = await req(base, 'POST', '/_test/reset', {
      body: {
        feed_token: 'feed-1',
        scanner_token: 'scan-1',
        ops_token: 'ops-1',
        teams: [
          { team_id: 't1', token: 't1-tok' },
          { team_id: 't2', token: 't2-tok' },
        ],
        deployments: [
          { deployment_id: 'd1', team_id: 't1', criticality: 4, windows: [0, 2, 4] },
          { deployment_id: 'd2', team_id: 't2', criticality: 3, windows: [0, 2, 4] },
        ],
      },
    });
    assert.equal(resetRes.status, 204);

    // 1. Default ecosystem = "plain", invalid ecosystem = 422
    const relPlain = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'r1',
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.equal(relPlain.status, 201);
    assert.deepEqual(relPlain.json, {
      release: { ecosystem: 'plain', package: 'libz', version: '1.0.0', day: 0 },
    });

    for (const badEco of [null, '', 'npm', 'Plain', 42]) {
      const bad = await req(base, 'POST', '/releases', {
        token: 'feed-1',
        idemKey: `bad-eco-${String(badEco)}`,
        body: { ecosystem: badEco, package: 'libz', version: '1.0.0', day: 0 },
      });
      assert.equal(bad.status, 422);
    }

    // 2. Same package name in different ecosystems + order-based duplicate release + text preservation
    const relHeron1 = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'r-h1',
      body: { ecosystem: 'heron', package: 'libz', version: '0!1.0.0', day: 0 },
    });
    assert.equal(relHeron1.status, 201);

    // Equivalent heron version -> 409 already_released
    const relHeronDup = await req(base, 'POST', '/releases', {
      token: 'feed-1',
      idemKey: 'r-h1-dup',
      body: { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 },
    });
    assert.equal(relHeronDup.status, 409);
    assert.equal(relHeronDup.json.error.code, 'already_released');

    // Equivalent heron release 2.0 (released as "0!2.0.0") & 3.0 (released as "3.0")
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-1',
          idemKey: 'r-h2',
          body: { ecosystem: 'heron', package: 'libz', version: '0!2.0.0', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-1',
          idemKey: 'r-h3',
          body: { ecosystem: 'heron', package: 'libz', version: '3.0', day: 0 },
        })
      ).status,
      201
    );

    // Crane + Wren releases for same package "libz"
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-1',
          idemKey: 'r-c1',
          body: { ecosystem: 'crane', package: 'libz', version: '0:1.01-0', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-1',
          idemKey: 'r-w1',
          body: { ecosystem: 'wren', package: 'libz', version: '1.0.0-alpha+rel', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'feed-1',
          idemKey: 'r-w2',
          body: { ecosystem: 'wren', package: 'libz', version: '1.0.0-1+rel', day: 0 },
        })
      ).status,
      201
    );

    // 3. Advisories with ecosystem-specific ranges & preserved bound text
    const advHeron = await req(base, 'POST', '/advisories', {
      token: 'feed-1',
      idemKey: 'a-h',
      body: {
        advisory_id: 'ADV-H',
        ecosystem: 'heron',
        package: 'libz',
        ranges: [{ introduced: '1.0.0.0', fixed: '2.0' }],
        severity: 80,
        likelihood: 200,
        day: 1,
      },
    });
    assert.equal(advHeron.status, 201);
    assert.equal(advHeron.json.advisory.ecosystem, 'heron');
    assert.equal(advHeron.json.advisory.ranges[0].introduced, '1.0.0.0');

    const advWren = await req(base, 'POST', '/advisories', {
      token: 'feed-1',
      idemKey: 'a-w',
      body: {
        advisory_id: 'ADV-W',
        ecosystem: 'wren',
        package: 'libz',
        ranges: [{ introduced: '1.0.0-alpha+adv', fixed: '1.0.0-1+adv' }],
        severity: 70,
        likelihood: 100,
        day: 1,
      },
    });
    assert.equal(advWren.status, 201);

    // 4. Scan reports multiple ecosystems of same package name "libz", with order-equivalent scan text
    const scanD1 = await req(base, 'POST', '/deployments/d1/scans', {
      token: 'scan-1',
      idemKey: 's-d1',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'libz', version: '1.0.0-alpha+scan' },
          { ecosystem: 'heron', package: 'libz', version: '1.0' },
          { ecosystem: 'crane', package: 'libz', version: '1.1' },
          { package: 'libz', version: '1.0.0' },
        ],
      },
    });
    assert.equal(scanD1.status, 200);
    // Sorted by (ecosystem asc, package asc): crane, heron, plain, wren; scan text preserved!
    assert.deepEqual(scanD1.json.deployment.packages, [
      { ecosystem: 'crane', package: 'libz', version: '1.1' },
      { ecosystem: 'heron', package: 'libz', version: '1.0' },
      { ecosystem: 'plain', package: 'libz', version: '1.0.0' },
      { ecosystem: 'wren', package: 'libz', version: '1.0.0-alpha+scan' },
    ]);

    // Duplicate (ecosystem, package) in scan -> 422
    const dupScan = await req(base, 'POST', '/deployments/d1/scans', {
      token: 'scan-1',
      idemKey: 's-dup',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'plain', package: 'libz', version: '1.0.0' },
          { package: 'libz', version: '1.0.0' },
        ],
      },
    });
    assert.equal(dupScan.status, 422);

    // 5. GET /exposures ecosystem filter & scan version text preservation
    const expAll = await req(base, 'GET', '/exposures', { token: 'ops-1' });
    assert.equal(expAll.status, 200);
    assert.equal(expAll.json.exposures.length, 2);
    assert.equal(expAll.json.exposures[0].ecosystem, 'heron');
    assert.equal(expAll.json.exposures[0].version, '1.0'); // scan text preserved
    assert.equal(expAll.json.exposures[1].ecosystem, 'wren');
    assert.equal(expAll.json.exposures[1].version, '1.0.0-alpha+scan');

    const expHeron = await req(base, 'GET', '/exposures?ecosystem=heron', { token: 'ops-1' });
    assert.equal(expHeron.status, 200);
    assert.equal(expHeron.json.exposures.length, 1);
    assert.equal(expHeron.json.exposures[0].advisory_id, 'ADV-H');

    assert.equal((await req(base, 'GET', '/exposures?ecosystem=', { token: 'ops-1' })).status, 422);
    assert.equal((await req(base, 'GET', '/exposures?ecosystem=npm', { token: 'ops-1' })).status, 422);
    assert.equal(
      (await req(base, 'GET', '/exposures?ecosystem=heron&ecosystem=wren', { token: 'ops-1' })).status,
      422
    );

    // 6. POST /yanks: auth, order-based lookup, released version text, idempotency, already_yanked, scan still allowed
    assert.equal((await req(base, 'POST', '/yanks', { body: {} })).status, 401);
    assert.equal((await req(base, 'POST', '/yanks', { token: 'ops-1', body: {} })).status, 403);
    assert.equal((await req(base, 'POST', '/yanks', { token: 't1-tok', body: {} })).status, 403);

    // Yank unknown release -> 409 unknown_release (recorded under idempotency key)
    const yankUnknown = await req(base, 'POST', '/yanks', {
      token: 'feed-1',
      idemKey: 'yk-unk',
      body: { ecosystem: 'heron', package: 'libz', version: '9.9', day: 2 },
    });
    assert.equal(yankUnknown.status, 409);
    assert.equal(yankUnknown.json.error.code, 'unknown_release');

    // Yank heron 3.0 using order-equivalent "0!3.0.0" -> 200 with released version "3.0"!
    const yankOk = await req(base, 'POST', '/yanks', {
      token: 'feed-1',
      idemKey: 'yk-3',
      body: { ecosystem: 'heron', package: 'libz', version: '0!3.0.0', day: 2 },
    });
    assert.equal(yankOk.status, 200);
    assert.deepEqual(yankOk.json, {
      yank: { ecosystem: 'heron', package: 'libz', version: '3.0', day: 2 },
    });

    // Replay same idempotency key -> identical 200
    const yankReplay = await req(base, 'POST', '/yanks', {
      token: 'feed-1',
      idemKey: 'yk-3',
      body: { ecosystem: 'heron', package: 'libz', version: '0!3.0.0', day: 2 },
    });
    assert.equal(yankReplay.status, 200);
    assert.deepEqual(yankReplay.json, yankOk.json);

    // Yank same release with new key -> 409 already_yanked
    const yankAgain = await req(base, 'POST', '/yanks', {
      token: 'feed-1',
      idemKey: 'yk-3-again',
      body: { ecosystem: 'heron', package: 'libz', version: '3.0', day: 2 },
    });
    assert.equal(yankAgain.status, 409);
    assert.equal(yankAgain.json.error.code, 'already_yanked');

    // Scan MAY still report a yanked release!
    const scanYanked = await req(base, 'POST', '/deployments/d2/scans', {
      token: 'scan-1',
      idemKey: 's-d2-yanked',
      body: { day: 2, packages: [{ ecosystem: 'heron', package: 'libz', version: '3.0' }] },
    });
    assert.equal(scanYanked.status, 200);

    // 7. POST /freezes: permissions, validation, other-team 404 recorded under idempotency key, blocks plans
    assert.equal((await req(base, 'POST', '/freezes', { body: {} })).status, 401);
    assert.equal((await req(base, 'POST', '/freezes', { token: 'feed-1', body: {} })).status, 403);
    assert.equal((await req(base, 'POST', '/freezes', { token: 'scan-1', body: {} })).status, 403);

    // Validation: from < day or until < from -> 422
    assert.equal(
      (
        await req(base, 'POST', '/freezes', {
          token: 't1-tok',
          idemKey: 'f-bad1',
          body: { deployment_id: 'd1', from: 1, until: 5, day: 2 },
        })
      ).status,
      422
    );
    assert.equal(
      (
        await req(base, 'POST', '/freezes', {
          token: 't1-tok',
          idemKey: 'f-bad2',
          body: { deployment_id: 'd1', from: 5, until: 4, day: 2 },
        })
      ).status,
      422
    );

    // Team t1 trying to freeze t2's deployment d2 -> 404 not_found (recorded under idempotency key!)
    const fOther = await req(base, 'POST', '/freezes', {
      token: 't1-tok',
      idemKey: 'f-other',
      body: { deployment_id: 'd2', from: 2, until: 4, day: 2 },
    });
    assert.equal(fOther.status, 404);
    assert.equal(fOther.json.error.code, 'not_found');

    // Replay same key even with day advancing later -> still 404 not_found!
    // First create freeze on d1 for days 2..2 by t1 (201)
    const fOwn = await req(base, 'POST', '/freezes', {
      token: 't1-tok',
      idemKey: 'f-own',
      body: { deployment_id: 'd1', from: 2, until: 2, day: 2 },
    });
    assert.equal(fOwn.status, 201);
    assert.deepEqual(fOwn.json, { freeze: { deployment_id: 'd1', from: 2, until: 2, day: 2 } });

    // Plan on day 2: d1 is frozen -> empty upgrades!
    const planDay2 = await req(base, 'POST', '/plans', {
      token: 'ops-1',
      idemKey: 'p-2',
      body: { day: 2, slots: 10 },
    });
    assert.equal(planDay2.status, 201);
    assert.deepEqual(planDay2.json.plan.upgrades, []);

    // Plan on day 4 (unfrozen window): d1 upgrades heron to non-yanked "0!2.0.0" and wren to "1.0.0-1+rel"
    const planDay4 = await req(base, 'POST', '/plans', {
      token: 'ops-1',
      idemKey: 'p-4',
      body: { day: 4, slots: 10 },
    });
    assert.equal(planDay4.status, 201);
    assert.deepEqual(planDay4.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'heron', package: 'libz', version: '0!2.0.0' },
      { deployment_id: 'd1', ecosystem: 'wren', package: 'libz', version: '1.0.0-1+rel' },
    ]);

    // Replay f-other (now day=2 < highest_day=4, Step 5 runs before Step 6 stale_time!) -> still 404 not_found
    const fOtherReplay = await req(base, 'POST', '/freezes', {
      token: 't1-tok',
      idemKey: 'f-other',
      body: { deployment_id: 'd2', from: 2, until: 4, day: 2 },
    });
    assert.equal(fOtherReplay.status, 404);
    assert.equal(fOtherReplay.json.error.code, 'not_found');

    // 8. Stage 2 export -> import roundtrip + tampered rejection leaves state untouched
    const exported = await req(base, 'GET', '/_test/export');
    assert.equal(exported.status, 200);
    assert.equal(exported.json.format, 'exposure-stage2-state-v1');
    assert.equal(exported.json.state.yanks.length, 1);
    assert.equal(exported.json.state.freezes.length, 1);

    const tampered = structuredClone(exported.json);
    tampered.state.highest_day = 999;
    const badImport = await req(base, 'POST', '/_test/import', { body: tampered });
    assert.equal(badImport.status, 422);
    assert.equal((await req(base, 'GET', '/summary', { token: 'ops-1' })).json.day, 4);

    // Import into a brand new Stage 2 server
    const store2 = new ExposureStore(':memory:');
    const server2 = createAppServer(store2);
    const base2 = await startServer(server2);
    try {
      const imp = await req(base2, 'POST', '/_test/import', { body: exported.json });
      assert.equal(imp.status, 204);
      const reExport = await req(base2, 'GET', '/_test/export');
      assert.deepEqual(reExport.json, exported.json);
    } finally {
      server2.close();
      store2.close();
    }
  } finally {
    server.close();
    store.close();
  }
});

test('Stage-1 State Takeover: real Stage 1 export imports into Stage 2 with plain ecosystem & verbatim idempotency replay', async () => {
  const s1Store = new Stage1Store(':memory:');
  const s1Server = createStage1Server(s1Store);
  const s1Base = await startServer(s1Server);

  const s2Store = new ExposureStore(':memory:');
  const s2Server = createAppServer(s2Store);
  const s2Base = await startServer(s2Server);

  try {
    // Populate realistic state on REAL Stage 1 service
    assert.equal(
      (
        await req(s1Base, 'POST', '/_test/reset', {
          body: {
            feed_token: 's1-feed',
            scanner_token: 's1-scan',
            ops_token: 's1-ops',
            teams: [{ team_id: 'teamA', token: 's1-tA' }],
            deployments: [{ deployment_id: 'depA', team_id: 'teamA', criticality: 4, windows: [0, 3, 5] }],
          },
        })
      ).status,
      204
    );

    const s1Rel1 = await req(s1Base, 'POST', '/releases', {
      token: 's1-feed',
      idemKey: 'k-rel-1',
      body: { package: 'openssl', version: '1.0.0', day: 0 },
    });
    assert.equal(s1Rel1.status, 201);
    assert.equal(s1Rel1.json.release.ecosystem, undefined); // Stage 1 had NO ecosystem field

    const s1Rel2 = await req(s1Base, 'POST', '/releases', {
      token: 's1-feed',
      idemKey: 'k-rel-2',
      body: { package: 'openssl', version: '1.1.0', day: 1 },
    });
    assert.equal(s1Rel2.status, 201);

    const s1Adv = await req(s1Base, 'POST', '/advisories', {
      token: 's1-feed',
      idemKey: 'k-adv-1',
      body: {
        advisory_id: 'CVE-1',
        package: 'openssl',
        ranges: [{ introduced: '1.0.0', fixed: '1.1.0' }],
        severity: 92,
        likelihood: 300,
        day: 2,
      },
    });
    assert.equal(s1Adv.status, 201);

    const s1Scan = await req(s1Base, 'POST', '/deployments/depA/scans', {
      token: 's1-scan',
      idemKey: 'k-scan-1',
      body: { day: 3, packages: [{ package: 'openssl', version: '1.0.0' }] },
    });
    assert.equal(s1Scan.status, 200);

    const s1Plan = await req(s1Base, 'POST', '/plans', {
      token: 's1-ops',
      idemKey: 'k-plan-1',
      body: { day: 3, slots: 2 },
    });
    assert.equal(s1Plan.status, 201);

    // Rotate teamA token in Stage 1 so usedTokens has old + new
    assert.equal(
      (
        await req(s1Base, 'POST', '/tokens', {
          token: 's1-ops',
          idemKey: 'k-rot-1',
          body: { team_id: 'teamA', token: 's1-tA-v2', day: 4 },
        })
      ).status,
      200
    );

    const s1Export = await req(s1Base, 'GET', '/_test/export');
    assert.equal(s1Export.status, 200);
    assert.equal(s1Export.json.format, 'exposure-stage1-state-v1');

    // Import Stage-1 export directly into Stage-2 service!
    const imp = await req(s2Base, 'POST', '/_test/import', { body: s1Export.json });
    assert.equal(imp.status, 204);

    // Verify reads now carry ecosystem: "plain", tokens/exposures/day preserved
    const depGet = await req(s2Base, 'GET', '/deployments/depA', { token: 's1-tA-v2' });
    assert.equal(depGet.status, 200);
    assert.deepEqual(depGet.json.deployment.packages, [
      { ecosystem: 'plain', package: 'openssl', version: '1.0.0' },
    ]);
    // Revoked Stage 1 token still 401
    assert.equal((await req(s2Base, 'GET', '/deployments/depA', { token: 's1-tA' })).status, 401);

    const expGet = await req(s2Base, 'GET', '/exposures', { token: 's1-ops' });
    assert.equal(expGet.status, 200);
    assert.equal(expGet.json.exposures.length, 1);
    assert.equal(expGet.json.exposures[0].ecosystem, 'plain');
    assert.equal(expGet.json.exposures[0].opened_day, 3);
    assert.equal(expGet.json.exposures[0].fix_by, 10);

    // CRITICAL: Replaying pre-export Stage-1 idempotent requests returns EXACT pre-export response verbatim!
    const replayRel = await req(s2Base, 'POST', '/releases', {
      token: 's1-feed',
      idemKey: 'k-rel-1',
      body: { package: 'openssl', version: '1.0.0', day: 0 },
    });
    assert.equal(replayRel.status, 201);
    assert.deepEqual(replayRel.json, s1Rel1.json);

    const replayPlan = await req(s2Base, 'POST', '/plans', {
      token: 's1-ops',
      idemKey: 'k-plan-1',
      body: { day: 3, slots: 2 },
    });
    assert.equal(replayPlan.status, 201);
    assert.deepEqual(replayPlan.json, s1Plan.json);

    // Stage 2 operations continue seamlessly on day 5 (new ecosystem, yanks, freezes)
    const s2NewRel = await req(s2Base, 'POST', '/releases', {
      token: 's1-feed',
      idemKey: 'k-s2-heron',
      body: { ecosystem: 'heron', package: 'openssl', version: '2.0', day: 5 },
    });
    assert.equal(s2NewRel.status, 201);

    const s2Yank = await req(s2Base, 'POST', '/yanks', {
      token: 's1-feed',
      idemKey: 'k-s2-yank',
      body: { package: 'openssl', version: '1.1.0', day: 5 },
    });
    assert.equal(s2Yank.status, 200);
    assert.deepEqual(s2Yank.json, {
      yank: { ecosystem: 'plain', package: 'openssl', version: '1.1.0', day: 5 },
    });

    // Stage 2 export now uses stage2 format with yanks populated and freezes []
    const s2Export = await req(s2Base, 'GET', '/_test/export');
    assert.equal(s2Export.json.format, 'exposure-stage2-state-v1');
    assert.equal(s2Export.json.state.yanks.length, 1);
    assert.deepEqual(s2Export.json.state.freezes, []);
  } finally {
    s1Server.close();
    s1Store.close();
    s2Server.close();
    s2Store.close();
  }
});
