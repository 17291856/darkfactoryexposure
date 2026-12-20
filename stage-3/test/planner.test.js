import test from 'node:test';
import assert from 'node:assert/strict';
import { TOKENS, resetBasic, startTestServer } from './helpers.js';
import { checkDeploymentUpgradesRule3, countPlanSlots } from '../src/planner.js';

test('Part 2: Official spec libz/api/worker example — 3 slots upgrades all 3, 2 slots leaves open', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv, [
      { deployment_id: 'd1', team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
    ]);

    const rels = [
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 1 },
      { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 1 },
      {
        ecosystem: 'wren',
        package: 'api',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }],
      },
      {
        ecosystem: 'wren',
        package: 'api',
        version: '2.0.0',
        day: 1,
        requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: null } }],
      },
      {
        ecosystem: 'wren',
        package: 'worker',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }],
      },
      {
        ecosystem: 'wren',
        package: 'worker',
        version: '2.0.0',
        day: 1,
        requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: '2.0.0' } }],
      },
    ];
    for (let i = 0; i < rels.length; i++) {
      assert.equal(
        (await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `r-${i}`, body: rels[i] })).status,
        201
      );
    }

    assert.equal(
      (
        await srv.req('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 'scan-1',
          body: {
            day: 1,
            packages: [
              { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
              { ecosystem: 'wren', package: 'api', version: '1.0.0' },
              { ecosystem: 'wren', package: 'worker', version: '1.0.0' },
            ],
          },
        })
      ).status,
      200
    );

    assert.equal(
      (
        await srv.req('POST', '/advisories', {
          token: TOKENS.feed,
          idemKey: 'adv-1',
          body: {
            advisory_id: 'A1',
            ecosystem: 'wren',
            package: 'libz',
            ranges: [{ introduced: null, fixed: '1.1.0' }],
            severity: 80,
            likelihood: 500,
            day: 2,
          },
        })
      ).status,
      201
    );

    // Day 2 with 2 slots: impossible to upgrade all 3 -> must return []!
    const p2 = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-day2',
      body: { day: 2, slots: 2 },
    });
    assert.equal(p2.status, 201);
    assert.deepEqual(p2.json.plan.upgrades, []);

    // Day 3 with 3 slots: Rule 4 MUST upgrade {api: 2.0.0, libz: 1.1.0, worker: 2.0.0} (NOT libz 2.0.0!)
    const p3 = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-day3',
      body: { day: 3, slots: 3 },
    });
    assert.equal(p3.status, 201);
    assert.deepEqual(p3.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'wren', package: 'api', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'wren', package: 'libz', version: '1.1.0' },
      { deployment_id: 'd1', ecosystem: 'wren', package: 'worker', version: '2.0.0' },
    ]);
  } finally {
    await srv.close();
  }
});

test('Part 2: Multi-hop chain, mutual cycle, missing required package, and unrelated broken dep', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv, [
      { deployment_id: 'd-chain', team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd-cycle', team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd-missing', team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd-broken-other', team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
    ]);

    const rels = [
      // Chain: a 2.0 requires b >= 2.0; b 2.0 requires c >= 2.0
      { ecosystem: 'plain', package: 'a', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'a', version: '2.0.0', day: 1, requires: [{ package: 'b', range: { introduced: '2.0.0', fixed: null } }] },
      { ecosystem: 'plain', package: 'b', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'b', version: '2.0.0', day: 1, requires: [{ package: 'c', range: { introduced: '2.0.0', fixed: null } }] },
      { ecosystem: 'plain', package: 'c', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'c', version: '2.0.0', day: 1 },
      // Mutual cycle: x 2.0 <-> y 2.0
      { ecosystem: 'wren', package: 'x', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'x', version: '2.0.0', day: 1, requires: [{ package: 'y', range: { introduced: '2.0.0', fixed: null } }] },
      { ecosystem: 'wren', package: 'y', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'y', version: '2.0.0', day: 1, requires: [{ package: 'x', range: { introduced: '2.0.0', fixed: null } }] },
      // Missing required package: m 2.0 requires ghost >= 1.0 (not run on d-missing)
      { ecosystem: 'wren', package: 'm', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'm', version: '2.0.0', day: 1, requires: [{ package: 'ghost', range: { introduced: '1.0.0', fixed: null } }] },
      // Unrelated pre-existing broken req: brk-a 1.0 requires brk-b >= 9.0 (dep runs brk-b 1.0), plus unrelated pkg u 1.0 -> 2.0
      { ecosystem: 'wren', package: 'brk-a', version: '1.0.0', day: 1, requires: [{ package: 'brk-b', range: { introduced: '9.0.0', fixed: null } }] },
      { ecosystem: 'wren', package: 'brk-b', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'u', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'u', version: '2.0.0', day: 1 },
    ];
    for (let i = 0; i < rels.length; i++) {
      assert.equal(
        (await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `r-${i}`, body: rels[i] })).status,
        201
      );
    }

    // Scans
    await srv.req('POST', '/deployments/d-chain/scans', {
      token: TOKENS.scanner,
      idemKey: 's-chain',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'plain', package: 'a', version: '1.0.0' },
          { ecosystem: 'plain', package: 'b', version: '1.0.0' },
          { ecosystem: 'plain', package: 'c', version: '1.0.0' },
        ],
      },
    });
    await srv.req('POST', '/deployments/d-cycle/scans', {
      token: TOKENS.scanner,
      idemKey: 's-cycle',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'x', version: '1.0.0' },
          { ecosystem: 'wren', package: 'y', version: '1.0.0' },
        ],
      },
    });
    await srv.req('POST', '/deployments/d-missing/scans', {
      token: TOKENS.scanner,
      idemKey: 's-missing',
      body: { day: 1, packages: [{ ecosystem: 'wren', package: 'm', version: '1.0.0' }] },
    });
    await srv.req('POST', '/deployments/d-broken-other/scans', {
      token: TOKENS.scanner,
      idemKey: 's-brk',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'brk-a', version: '1.0.0' },
          { ecosystem: 'wren', package: 'brk-b', version: '1.0.0' },
          { ecosystem: 'wren', package: 'u', version: '1.0.0' },
        ],
      },
    });

    // Advisories on a, x, m, u
    const advs = [
      { id: 'A-chain', eco: 'plain', pkg: 'a' },
      { id: 'A-cycle', eco: 'wren', pkg: 'x' },
      { id: 'A-missing', eco: 'wren', pkg: 'm' },
      { id: 'A-u', eco: 'wren', pkg: 'u' },
    ];
    for (const a of advs) {
      assert.equal(
        (
          await srv.req('POST', '/advisories', {
            token: TOKENS.feed,
            idemKey: `adv-${a.id}`,
            body: {
              advisory_id: a.id,
              ecosystem: a.eco,
              package: a.pkg,
              ranges: [{ introduced: null, fixed: '2.0.0' }],
              severity: 70,
              likelihood: 200,
              day: 2,
            },
          })
        ).status,
        201
      );
    }

    // Plan with 10 slots: must upgrade d-chain (a,b,c = 3 slots), d-cycle (x,y = 2 slots), d-broken-other (u = 1 slot),
    // and MUST NOT upgrade d-missing (requires ghost not run by d-missing)! Total = 6 slots.
    const planRes = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-all',
      body: { day: 2, slots: 10 },
    });
    assert.equal(planRes.status, 201);
    const upgrades = planRes.json.plan.upgrades;
    assert.equal(countPlanSlots(upgrades), 6);
    assert.deepEqual(upgrades, [
      { deployment_id: 'd-broken-other', ecosystem: 'wren', package: 'u', version: '2.0.0' },
      { deployment_id: 'd-chain', ecosystem: 'plain', package: 'a', version: '2.0.0' },
      { deployment_id: 'd-chain', ecosystem: 'plain', package: 'b', version: '2.0.0' },
      { deployment_id: 'd-chain', ecosystem: 'plain', package: 'c', version: '2.0.0' },
      { deployment_id: 'd-cycle', ecosystem: 'wren', package: 'x', version: '2.0.0' },
      { deployment_id: 'd-cycle', ecosystem: 'wren', package: 'y', version: '2.0.0' },
    ]);
  } finally {
    await srv.close();
  }
});

test('Part 2: Multi-deployment shared-slot coordinated bundle + Rule 4 saturation with negative netSaving', async () => {
  const srv = await startTestServer();
  try {
    // 5 deployments all needing {wren/libz: 1.1.0, wren/api: 2.0.0} -> should all fit in ONLY 2 slots!
    // Plus 1 deployment d-neg whose companion upgrade introduces a huge new advisory (negative netSaving)
    // to verify Phase 2 Rule 4 saturation still picks it when slots remain.
    const deps = [];
    for (let i = 1; i <= 5; i++) {
      deps.push({ deployment_id: `w${i}`, team_id: 'alpha', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] });
    }
    deps.push({ deployment_id: 'd-neg', team_id: 'beta', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] });
    await resetBasic(srv, deps);

    const rels = [
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 1 },
      { ecosystem: 'wren', package: 'api', version: '1.0.0', day: 1, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
      { ecosystem: 'wren', package: 'api', version: '2.0.0', day: 1, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: null } }] },
      { ecosystem: 'plain', package: 'bad-base', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'bad-base', version: '2.0.0', day: 1 },
      { ecosystem: 'plain', package: 'bad-comp', version: '1.0.0', day: 1, requires: [{ package: 'bad-base', range: { introduced: null, fixed: '2.0.0' } }] },
      { ecosystem: 'plain', package: 'bad-comp', version: '2.0.0', day: 1, requires: [{ package: 'bad-base', range: { introduced: '2.0.0', fixed: null } }] },
    ];
    for (let i = 0; i < rels.length; i++) {
      await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `r-${i}`, body: rels[i] });
    }

    for (let i = 1; i <= 5; i++) {
      await srv.req('POST', `/deployments/w${i}/scans`, {
        token: TOKENS.scanner,
        idemKey: `s-w${i}`,
        body: {
          day: 1,
          packages: [
            { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
            { ecosystem: 'wren', package: 'api', version: '1.0.0' },
          ],
        },
      });
    }
    await srv.req('POST', '/deployments/d-neg/scans', {
      token: TOKENS.scanner,
      idemKey: 's-neg',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'plain', package: 'bad-base', version: '1.0.0' },
          { ecosystem: 'plain', package: 'bad-comp', version: '1.0.0' },
        ],
      },
    });

    // Advisory on wren/libz < 1.1.0
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'adv-libz',
      body: {
        advisory_id: 'A-LIBZ',
        ecosystem: 'wren',
        package: 'libz',
        ranges: [{ introduced: null, fixed: '1.1.0' }],
        severity: 60,
        likelihood: 300,
        day: 2,
      },
    });
    // Small advisory on plain/bad-base < 2.0.0, HUGE advisory on plain/bad-comp >= 2.0.0 (negative netSaving!)
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'adv-base',
      body: {
        advisory_id: 'A-BASE',
        ecosystem: 'plain',
        package: 'bad-base',
        ranges: [{ introduced: null, fixed: '2.0.0' }],
        severity: 10,
        likelihood: 10,
        day: 2,
      },
    });
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'adv-comp-trap',
      body: {
        advisory_id: 'A-TRAP',
        ecosystem: 'plain',
        package: 'bad-comp',
        ranges: [{ introduced: '2.0.0', fixed: null }],
        severity: 100,
        likelihood: 900,
        day: 2,
      },
    });

    // Day 2 with slots = 2: ALL 5 wren deployments upgraded (10 upgrades in 2 shared slots!), d-neg skipped!
    const p2 = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-2',
      body: { day: 2, slots: 2 },
    });
    assert.equal(p2.status, 201);
    assert.equal(p2.json.plan.upgrades.length, 10);
    assert.equal(countPlanSlots(p2.json.plan.upgrades), 2);
    assert.ok(p2.json.plan.upgrades.every((u) => u.deployment_id.startsWith('w')));

    // Day 3 with slots = 4: 2 shared slots for w1..w5 + 2 slots for d-neg (Phase 2 Rule 4 saturation!)
    const p3 = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-3',
      body: { day: 3, slots: 4 },
    });
    assert.equal(p3.status, 201);
    assert.equal(p3.json.plan.upgrades.length, 12);
    assert.equal(countPlanSlots(p3.json.plan.upgrades), 4);
    assert.ok(p3.json.plan.upgrades.some((u) => u.deployment_id === 'd-neg' && u.package === 'bad-base'));
    assert.ok(p3.json.plan.upgrades.some((u) => u.deployment_id === 'd-neg' && u.package === 'bad-comp'));
  } finally {
    await srv.close();
  }
});

test('Part 2: Scale performance benchmark — 80 deployments with multi-package requires < 1000ms', async () => {
  const srv = await startTestServer();
  try {
    const deps = [];
    for (let i = 0; i < 80; i++) {
      deps.push({
        deployment_id: `dep-${String(i).padStart(3, '0')}`,
        team_id: i % 2 === 0 ? 'alpha' : 'beta',
        criticality: (i % 5) + 1,
        windows: [0, 1, 2, 3, 4, 5, 6],
      });
    }
    await resetBasic(srv, deps);

    // 5 ecosystems/stacks with requires
    for (let s = 0; s < 5; s++) {
      const eco = s === 0 ? 'plain' : s === 1 ? 'wren' : s === 2 ? 'heron' : 'crane';
      const lib = `lib-${s}`;
      const app = `app-${s}`;
      await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `rl-${s}-1`, body: { ecosystem: eco, package: lib, version: '1.0.0', day: 1 } });
      await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `rl-${s}-2`, body: { ecosystem: eco, package: lib, version: '1.1.0', day: 1 } });
      await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `rl-${s}-3`, body: { ecosystem: eco, package: lib, version: '2.0.0', day: 1 } });
      await srv.req('POST', '/releases', {
        token: TOKENS.feed,
        idemKey: `ra-${s}-1`,
        body: { ecosystem: eco, package: app, version: '1.0.0', day: 1, requires: [{ package: lib, range: { introduced: null, fixed: '1.1.0' } }] },
      });
      await srv.req('POST', '/releases', {
        token: TOKENS.feed,
        idemKey: `ra-${s}-2`,
        body: { ecosystem: eco, package: app, version: '2.0.0', day: 1, requires: [{ package: lib, range: { introduced: '1.1.0', fixed: '2.0.0' } }] },
      });
      await srv.req('POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: `adv-${s}`,
        body: {
          advisory_id: `ADV-${s}`,
          ecosystem: eco,
          package: lib,
          ranges: [{ introduced: null, fixed: '1.1.0' }],
          severity: 50 + s * 10,
          likelihood: 200,
          day: 2,
        },
      });
    }

    for (let i = 0; i < 80; i++) {
      const s = i % 5;
      const eco = s === 0 ? 'plain' : s === 1 ? 'wren' : s === 2 ? 'heron' : 'crane';
      await srv.req('POST', `/deployments/dep-${String(i).padStart(3, '0')}/scans`, {
        token: TOKENS.scanner,
        idemKey: `sc-${i}`,
        body: {
          day: 1,
          packages: [
            { ecosystem: eco, package: `lib-${s}`, version: '1.0.0' },
            { ecosystem: eco, package: `app-${s}`, version: '1.0.0' },
          ],
        },
      });
    }

    const t0 = performance.now();
    const pRes = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'plan-scale',
      body: { day: 2, slots: 20 },
    });
    const elapsedMs = performance.now() - t0;
    assert.equal(pRes.status, 201);
    assert.ok(elapsedMs < 1000, `Planner took ${elapsedMs.toFixed(1)}ms (> 1000ms)`);
    assert.ok(countPlanSlots(pRes.json.plan.upgrades) <= 20);
    // Verify Rule 3 holds for EVERY upgraded deployment!
    const byDep = new Map();
    for (const u of pRes.json.plan.upgrades) {
      if (!byDep.has(u.deployment_id)) byDep.set(u.deployment_id, new Map());
      const pKey = `${u.ecosystem}\0${u.package}`;
      const relMap = srv.store.state.releasesByPkg.get(pKey);
      const rel = Array.from(relMap.values()).find((r) => r.version === u.version);
      byDep.get(u.deployment_id).set(pKey, rel);
    }
    for (const [depId, upMap] of byDep.entries()) {
      const dep = srv.store.state.deployments.get(depId);
      assert.equal(
        checkDeploymentUpgradesRule3(dep, upMap, srv.store.state.releasesByPkg),
        true,
        `Rule 3 violated on ${depId}`
      );
    }
  } finally {
    await srv.close();
  }
});

test('Part 2 Adversarial: 0-extra-slot Rule 4 saturation & cumulative same-deployment Rule 3 lock', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv, [
      { deployment_id: 'd1', team_id: 'alpha', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd2', team_id: 'alpha', criticality: 2, windows: [0, 1, 2, 3, 4, 5, 6] },
    ]);

    // On d1: libA 1.0 -> 2.0 (closes high-sev advisory A-HI), libA 2.0 requires libB in [1.0, 2.0).
    // Also libB 1.0 has a low-sev advisory A-LO fixed in libB 2.0.
    // Because libA 2.0 requires libB < 2.0, d1 CANNOT upgrade BOTH libA->2.0 and libB->2.0!
    // (Must pick libA->2.0 for higher risk reduction, and MUST NOT then also add libB->2.0 in Phase 2!)
    // Meanwhile, on d2: wren/shared 1.0 -> 2.0 is a 0-extra-slot negative-saving upgrade (due to a trap advisory
    // on d2's companion or version), while d1 also upgrades wren/shared 1.0 -> 2.0 (positive on d1? wait:
    // use two advisories so wren/shared 2.0 is positive on d1 and negative on d2: d2 only has the low-sev open,
    // wait: advisories are per package! Use d1 running 1.0 (has BOTH high+low), d2 running 1.5 (only has low),
    // and 2.0 fixes both but opens a medium advisory so netSaving > 0 on d1 and < 0 on d2!).
    const rels = [
      { ecosystem: 'plain', package: 'liba', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'liba', version: '2.0.0', day: 1, requires: [{ package: 'libb', range: { introduced: '1.0.0', fixed: '2.0.0' } }] },
      { ecosystem: 'plain', package: 'libb', version: '1.0.0', day: 1 },
      { ecosystem: 'plain', package: 'libb', version: '2.0.0', day: 1 },
      { ecosystem: 'wren', package: 'shpkg', version: '1.0.0', day: 1 },
      { ecosystem: 'wren', package: 'shpkg', version: '1.5.0', day: 1 },
      { ecosystem: 'wren', package: 'shpkg', version: '2.0.0', day: 1 },
    ];
    for (let i = 0; i < rels.length; i++) {
      await srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: `ar-${i}`, body: rels[i] });
    }
    await srv.req('POST', '/yanks', {
      token: TOKENS.feed,
      idemKey: 'ay-150',
      body: { ecosystem: 'wren', package: 'shpkg', version: '1.5.0', day: 1 },
    });

    await srv.req('POST', '/deployments/d1/scans', {
      token: TOKENS.scanner,
      idemKey: 'as-1',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'plain', package: 'liba', version: '1.0.0' },
          { ecosystem: 'plain', package: 'libb', version: '1.0.0' },
          { ecosystem: 'wren', package: 'shpkg', version: '1.0.0' },
        ],
      },
    });
    await srv.req('POST', '/deployments/d2/scans', {
      token: TOKENS.scanner,
      idemKey: 'as-2',
      body: {
        day: 1,
        packages: [{ ecosystem: 'wren', package: 'shpkg', version: '1.5.0' }],
      },
    });

    // Advisories
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'aa-1',
      body: { advisory_id: 'A-LIBA', ecosystem: 'plain', package: 'liba', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 90, likelihood: 500, day: 2 },
    });
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'aa-2',
      body: { advisory_id: 'A-LIBB', ecosystem: 'plain', package: 'libb', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 10, likelihood: 10, day: 2 },
    });
    // shpkg: 1.0.0 has A-SH-HI (sev 95) + A-SH-LO (sev 5); 1.5.0 has ONLY A-SH-LO (sev 5); 2.0.0 opens A-SH-MED (sev 50)!
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'aa-3',
      body: { advisory_id: 'A-SH-HI', ecosystem: 'wren', package: 'shpkg', ranges: [{ introduced: null, fixed: '1.5.0' }], severity: 95, likelihood: 500, day: 2 },
    });
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'aa-4',
      body: { advisory_id: 'A-SH-LO', ecosystem: 'wren', package: 'shpkg', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 5, likelihood: 10, day: 2 },
    });
    await srv.req('POST', '/advisories', {
      token: TOKENS.feed,
      idemKey: 'aa-5',
      body: { advisory_id: 'A-SH-MED', ecosystem: 'wren', package: 'shpkg', ranges: [{ introduced: '2.0.0', fixed: null }], severity: 50, likelihood: 100, day: 2 },
    });

    // Plan with 5 slots (slotsUsed will be < 5):
    // - d1 upgrades liba->2.0.0 (1 slot), MUST NOT upgrade libb->2.0.0 (violates liba 2.0.0's requires!)
    // - d1 upgrades shpkg->2.0.0 (1 slot)
    // - Because slotsUsed = 2 < 5, Rule 4 MUST STILL saturate d2: shpkg->2.0.0 (0 extra slots, even though netSaving < 0 on d2)!
    const pRes = await srv.req('POST', '/plans', {
      token: TOKENS.ops,
      idemKey: 'ap-1',
      body: { day: 2, slots: 5 },
    });
    assert.equal(pRes.status, 201);
    assert.deepEqual(pRes.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'plain', package: 'liba', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'wren', package: 'shpkg', version: '2.0.0' },
      { deployment_id: 'd2', ecosystem: 'wren', package: 'shpkg', version: '2.0.0' },
    ]);
    assert.equal(countPlanSlots(pRes.json.plan.upgrades), 2);
  } finally {
    await srv.close();
  }
});
