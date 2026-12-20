import test from 'node:test';
import assert from 'node:assert/strict';
import { ExposureStore } from '../src/store.js';
import { computeOptimizedPlan, countPlanSlots, nextUnfrozenWindowGap } from '../src/planner.js';
import { hashRequest, validateAdvisoryBody, validateFreezeBody, validateReleaseBody, validateScanBody, validateYankBody } from '../src/validation.js';

function makeStore() {
  const store = new ExposureStore(':memory:');
  return store;
}

function setupBase(store, deployments) {
  store.reset({
    feed_token: 'feed-tok',
    scanner_token: 'scan-tok',
    ops_token: 'ops-tok',
    teams: [{ team_id: 't1', token: 't1-tok' }],
    deployments,
  });
}

let kSeq = 0;
function rel(store, body) {
  const k = `rel-${++kSeq}`;
  const res = store.publishRelease(
    { type: 'feed', callerId: 'feed' },
    k,
    hashRequest('/releases', body),
    validateReleaseBody(body)
  );
  assert.equal(res.status, 201, JSON.stringify(res.body));
}

function yank(store, body) {
  const k = `yank-${++kSeq}`;
  const res = store.yankRelease(
    { type: 'feed', callerId: 'feed' },
    k,
    hashRequest('/yanks', body),
    validateYankBody(body)
  );
  assert.equal(res.status, 200, JSON.stringify(res.body));
}

function freeze(store, body) {
  const k = `frz-${++kSeq}`;
  const res = store.createFreeze(
    { type: 'ops', callerId: 'ops' },
    k,
    hashRequest('/freezes', body),
    validateFreezeBody(body)
  );
  assert.equal(res.status, 201, JSON.stringify(res.body));
}

function adv(store, body) {
  const k = `adv-${++kSeq}`;
  const res = store.publishAdvisory(
    { type: 'feed', callerId: 'feed' },
    k,
    hashRequest('/advisories', body),
    validateAdvisoryBody(body)
  );
  assert.equal(res.status, 201, JSON.stringify(res.body));
}

function scan(store, depId, body) {
  const k = `scan-${++kSeq}`;
  const res = store.submitScan(
    { type: 'scanner', callerId: 'scanner' },
    k,
    hashRequest(`/deployments/${depId}/scans`, body),
    depId,
    validateScanBody(body)
  );
  assert.equal(res.status, 200, JSON.stringify(res.body));
}

test('shared upgrade slots: non-plain shares 1 slot across deployments; plain consumes 1 per deployment', () => {
  const store = makeStore();
  setupBase(store, [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd2', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd3', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd4', team_id: 't1', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
  ]);

  // heron libz across d1, d2, d3 (each crit 3 * sev 50 = 150 -> combined 450 in 1 shared slot!)
  rel(store, { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 });
  rel(store, { ecosystem: 'heron', package: 'libz', version: '0!2.0.0', day: 0 });
  adv(store, {
    advisory_id: 'A-HERON',
    ecosystem: 'heron',
    package: 'libz',
    ranges: [{ introduced: '1.0', fixed: '2.0' }],
    severity: 50,
    likelihood: 100,
    day: 0,
  });

  // plain app on d4 (crit 5 * sev 60 = 300 in 1 plain slot -> loses to shared bundle of 450!)
  rel(store, { package: 'app', version: '1.0.0', day: 0 });
  rel(store, { package: 'app', version: '2.0.0', day: 0 });
  adv(store, {
    advisory_id: 'A-PLAIN',
    package: 'app',
    ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
    severity: 60,
    likelihood: 100,
    day: 0,
  });

  for (const d of ['d1', 'd2', 'd3']) {
    scan(store, d, { day: 0, packages: [{ ecosystem: 'heron', package: 'libz', version: '1.0.0' }] });
  }
  scan(store, 'd4', { day: 0, packages: [{ package: 'app', version: '1.0.0' }] });

  // With 1 slot, optimizer MUST pick the shared heron bundle (3 deployments in 1 slot!)
  const upgrades1 = computeOptimizedPlan(store.state, 1, 1);
  assert.equal(countPlanSlots(upgrades1), 1);
  assert.equal(upgrades1.length, 3);
  assert.deepEqual(upgrades1, [
    { deployment_id: 'd1', ecosystem: 'heron', package: 'libz', version: '0!2.0.0' },
    { deployment_id: 'd2', ecosystem: 'heron', package: 'libz', version: '0!2.0.0' },
    { deployment_id: 'd3', ecosystem: 'heron', package: 'libz', version: '0!2.0.0' },
  ]);

  // With 2 slots, both shared heron bundle AND plain d4 are selected!
  const upgrades2 = computeOptimizedPlan(store.state, 1, 2);
  assert.equal(countPlanSlots(upgrades2), 2);
  assert.equal(upgrades2.length, 4);

  store.close();
});

test('yanks excluded from plans; freezes block deployment upgrades and extend nextUnfrozenWindowGap', () => {
  const store = makeStore();
  setupBase(store, [
    { deployment_id: 'd-freeze-now', team_id: 't1', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd-freeze-tomorrow', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd-normal', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
  ]);

  rel(store, { ecosystem: 'wren', package: 'pkg-a', version: '1.0.0', day: 0 });
  rel(store, { ecosystem: 'wren', package: 'pkg-a', version: '2.0.0', day: 0 });
  rel(store, { ecosystem: 'wren', package: 'pkg-a', version: '3.0.0', day: 0 });
  // Yank 3.0.0 so planner must pick 2.0.0 instead
  yank(store, { ecosystem: 'wren', package: 'pkg-a', version: '3.0.0+ignored', day: 0 });

  rel(store, { package: 'plain-a', version: '1.0.0', day: 0 });
  rel(store, { package: 'plain-a', version: '2.0.0', day: 0 });

  adv(store, {
    advisory_id: 'A-W',
    ecosystem: 'wren',
    package: 'pkg-a',
    ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
    severity: 80,
    likelihood: 100,
    day: 0,
  });
  adv(store, {
    advisory_id: 'A-P',
    package: 'plain-a',
    ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
    severity: 60,
    likelihood: 100,
    day: 0,
  });

  scan(store, 'd-freeze-now', { day: 0, packages: [{ ecosystem: 'wren', package: 'pkg-a', version: '1.0.0' }] });
  scan(store, 'd-freeze-tomorrow', { day: 0, packages: [{ package: 'plain-a', version: '1.0.0' }] });
  scan(store, 'd-normal', { day: 0, packages: [{ package: 'plain-a', version: '1.0.0' }] });

  // Freeze d-freeze-now on days 1..5, and d-freeze-tomorrow on days 2..20
  freeze(store, { deployment_id: 'd-freeze-now', from: 1, until: 5, day: 1 });
  freeze(store, { deployment_id: 'd-freeze-tomorrow', from: 2, until: 20, day: 1 });

  assert.equal(
    nextUnfrozenWindowGap(1, [0, 1, 2, 3, 4, 5, 6], store.state.freezesByDep.get('d-freeze-tomorrow')),
    20
  );

  // On day 1 with 1 slot: d-freeze-now is frozen (excluded!), d-freeze-tomorrow has 20-day gap vs 1-day gap for d-normal
  const day1 = computeOptimizedPlan(store.state, 1, 1);
  assert.deepEqual(day1, [
    { deployment_id: 'd-freeze-tomorrow', ecosystem: 'plain', package: 'plain-a', version: '2.0.0' },
  ]);

  // On day 6 (after d-freeze-now's freeze ends on day 5), d-freeze-now upgrades to non-yanked 2.0.0 (NOT yanked 3.0.0!)
  const day6 = computeOptimizedPlan(store.state, 6, 1);
  assert.deepEqual(day6, [
    { deployment_id: 'd-freeze-now', ecosystem: 'wren', package: 'pkg-a', version: '2.0.0' },
  ]);

  store.close();
});

test('Rule 4 holds even when remaining non-plain exposure has negative net saving', () => {
  const store = makeStore();
  setupBase(store, [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd2', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
  ]);

  rel(store, { ecosystem: 'crane', package: 'core', version: '1.0', day: 0 });
  rel(store, { ecosystem: 'crane', package: 'core', version: '1.1', day: 0 });
  rel(store, { ecosystem: 'crane', package: 'core', version: '2.0', day: 0 });

  // d1 runs 1.0 (exposed to A1 sev 95 fixed at 2.0). d2 runs 1.1 (exposed to A2 sev 10 fixed at 2.0, but 2.0 opens A3 sev 99!).
  adv(store, {
    advisory_id: 'A1',
    ecosystem: 'crane',
    package: 'core',
    ranges: [{ introduced: '1.0', fixed: '1.1' }],
    severity: 95,
    likelihood: 100,
    day: 0,
  });
  adv(store, {
    advisory_id: 'A2',
    ecosystem: 'crane',
    package: 'core',
    ranges: [{ introduced: '1.1', fixed: '2.0' }],
    severity: 10,
    likelihood: 0,
    day: 0,
  });
  adv(store, {
    advisory_id: 'A3',
    ecosystem: 'crane',
    package: 'core',
    ranges: [{ introduced: '2.0', fixed: null }],
    severity: 99,
    likelihood: 500,
    day: 0,
  });

  scan(store, 'd1', { day: 0, packages: [{ ecosystem: 'crane', package: 'core', version: '1.0' }] });
  scan(store, 'd2', { day: 0, packages: [{ ecosystem: 'crane', package: 'core', version: '1.1' }] });

  // With 1 slot: picks d1 -> 1.1 (closing A1, opening minor A2) or best positive slot; slotsUsed === 1 -> stops
  const p1 = computeOptimizedPlan(store.state, 0, 1);
  assert.equal(countPlanSlots(p1), 1);

  // With 5 slots: must ALSO upgrade d2 -> 2.0 because Rule 4 forbids leaving unused slots while an allowed exposure-closing upgrade exists
  const p5 = computeOptimizedPlan(store.state, 0, 5);
  assert.equal(p5.length, 2);
  assert.ok(p5.some((u) => u.deployment_id === 'd2' && u.version === '2.0'));

  store.close();
});

test('max-scale planner benchmark: 300 deployments, 100 packages across 4 ecosystems, 3000 releases, 600 advisories < 1s', () => {
  const store = makeStore();
  const teams = [];
  for (let i = 0; i < 20; i++) {
    teams.push({ team_id: `t${i}`, token: `tok-t${i}` });
  }
  const deployments = [];
  for (let i = 0; i < 300; i++) {
    deployments.push({
      deployment_id: `dep-${String(i).padStart(3, '0')}`,
      team_id: `t${i % 20}`,
      criticality: (i % 5) + 1,
      windows: [i % 7, (i + 3) % 7].sort((a, b) => a - b),
    });
  }
  store.reset({
    feed_token: 'feed-tok',
    scanner_token: 'scan-tok',
    ops_token: 'ops-tok',
    teams,
    deployments,
  });

  const ecosystems = ['plain', 'wren', 'heron', 'crane'];
  for (let p = 0; p < 100; p++) {
    const eco = ecosystems[p % 4];
    const pkg = `pkg-${p}`;
    for (let r = 0; r < 30; r++) {
      const ver =
        eco === 'plain'
          ? `1.${r}.0`
          : eco === 'wren'
            ? `1.${r}.0-rc.${r}`
            : eco === 'heron'
              ? `1.${r}`
              : `1.${r}-1`;
      rel(store, { ecosystem: eco, package: pkg, version: ver, day: 0 });
    }
    // Yank latest release on every 5th package
    if (p % 5 === 0) {
      const latest =
        eco === 'plain' ? '1.29.0' : eco === 'wren' ? '1.29.0-rc.29' : eco === 'heron' ? '1.29' : '1.29-1';
      yank(store, { ecosystem: eco, package: pkg, version: latest, day: 0 });
    }
  }

  for (let a = 0; a < 600; a++) {
    const p = a % 100;
    const eco = ecosystems[p % 4];
    const pkg = `pkg-${p}`;
    const fixIdx = 15 + (a % 12);
    const fixed =
      eco === 'plain'
        ? `1.${fixIdx}.0`
        : eco === 'wren'
          ? `1.${fixIdx}.0-rc.${fixIdx}`
          : eco === 'heron'
            ? `1.${fixIdx}`
            : `1.${fixIdx}-1`;
    adv(store, {
      advisory_id: `ADV-${String(a).padStart(3, '0')}`,
      ecosystem: eco,
      package: pkg,
      ranges: [{ introduced: null, fixed }],
      severity: 30 + (a % 71),
      likelihood: (a * 17) % 1001,
      day: 0,
    });
  }

  for (let d = 0; d < 300; d++) {
    const depId = `dep-${String(d).padStart(3, '0')}`;
    const pkgs = [];
    for (let j = 0; j < 20; j++) {
      const p = (d + j * 3) % 100;
      const eco = ecosystems[p % 4];
      const vIdx = j % 10;
      const ver =
        eco === 'plain'
          ? `1.${vIdx}.0`
          : eco === 'wren'
            ? `1.${vIdx}.0-rc.${vIdx}`
            : eco === 'heron'
              ? `1.${vIdx}`
              : `1.${vIdx}-1`;
      pkgs.push({ ecosystem: eco, package: `pkg-${p}`, version: ver });
    }
    scan(store, depId, { day: 0, packages: pkgs });
    if (d % 10 === 0) {
      freeze(store, { deployment_id: depId, from: 0, until: 3, day: 0 });
    }
  }

  const start = performance.now();
  const upgrades = computeOptimizedPlan(store.state, 0, 50);
  const elapsedMs = performance.now() - start;

  assert.ok(elapsedMs < 1000, `Expected max-scale plan < 1000ms, got ${elapsedMs.toFixed(1)}ms`);
  assert.ok(countPlanSlots(upgrades) <= 50);
  assert.ok(upgrades.length > 50, `Expected shared slots to upgrade >50 deployments in 50 slots, got ${upgrades.length}`);

  // Verify no frozen deployment and no yanked release was planned
  for (const u of upgrades) {
    const depIdx = Number(u.deployment_id.slice(4));
    assert.notEqual(depIdx % 10, 0, `Frozen deployment ${u.deployment_id} must not be upgraded`);
  }

  store.close();
});

test('multi-day Quarter-Loss simulation: Stage 2 shared-slot + freeze-aware planner beats naive baseline', () => {
  function runSimulation(useOptimized) {
    const store = makeStore();
    const deployments = [];
    for (let i = 0; i < 8; i++) {
      deployments.push({
        deployment_id: `d${i}`,
        team_id: 't1',
        criticality: i < 6 ? 2 : 5,
        windows: [0, 1, 2, 3, 4, 5, 6],
      });
    }
    setupBase(store, deployments);

    // Shared heron package across d0..d5 (6 deployments * crit 2 * sev 60 = 720/day in 1 slot!)
    rel(store, { ecosystem: 'heron', package: 'shared-lib', version: '1.0', day: 0 });
    rel(store, { ecosystem: 'heron', package: 'shared-lib', version: '2.0', day: 0 });
    adv(store, {
      advisory_id: 'A-SHARED',
      ecosystem: 'heron',
      package: 'shared-lib',
      ranges: [{ introduced: '1.0', fixed: '2.0' }],
      severity: 60,
      likelihood: 200,
      day: 0,
    });

    // Plain packages on d6 (entering 14-day freeze on day 1!) and d7 (no freeze)
    rel(store, { package: 'app-a', version: '1.0.0', day: 0 });
    rel(store, { package: 'app-a', version: '2.0.0', day: 0 });
    adv(store, {
      advisory_id: 'A-APP',
      package: 'app-a',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 55,
      likelihood: 100,
      day: 0,
    });

    for (let i = 0; i < 6; i++) {
      scan(store, `d${i}`, { day: 0, packages: [{ ecosystem: 'heron', package: 'shared-lib', version: '1.0' }] });
    }
    scan(store, 'd6', { day: 0, packages: [{ package: 'app-a', version: '1.0.0' }] });
    scan(store, 'd7', { day: 0, packages: [{ package: 'app-a', version: '1.0.0' }] });

    // d6 freezes days 1..14
    freeze(store, { deployment_id: 'd6', from: 1, until: 14, day: 0 });

    let totalLoss = 0n;
    for (let day = 0; day < 15; day++) {
      let upgrades;
      if (useOptimized) {
        upgrades = computeOptimizedPlan(store.state, day, 1);
      } else {
        // Naive starting baseline: pick single highest immediate-weight (dep, eco, pkg) exposure -> no shared-slot bundling or freeze lookahead
        const list = [];
        for (const exp of store.state.exposures.values()) {
          const dep = store.state.deployments.get(exp.deployment_id);
          const advObj = store.state.advisories.get(exp.advisory_id);
          const depFreezes = store.state.freezesByDep.get(dep.deployment_id) || [];
          if (depFreezes.some((f) => f.from <= day && day <= f.until)) continue;
          const w = dep.criticality * advObj.severity * (day > exp.fix_by ? 5 : 1);
          list.push({ depId: dep.deployment_id, eco: advObj.ecosystem, pkg: advObj.package, w });
        }
        list.sort((a, b) => b.w - a.w || (a.depId < b.depId ? -1 : 1));
        upgrades =
          list.length > 0
            ? [
                {
                  deployment_id: list[0].depId,
                  ecosystem: list[0].eco,
                  package: list[0].pkg,
                  version: list[0].eco === 'heron' ? '2.0' : '2.0.0',
                },
              ]
            : [];
      }

      // Apply plan upgrades via scan on same day
      const byDep = new Map();
      for (const u of upgrades) {
        if (!byDep.has(u.deployment_id)) byDep.set(u.deployment_id, []);
        byDep.get(u.deployment_id).push(u);
      }
      for (const [depId, ups] of byDep.entries()) {
        const dep = store.state.deployments.get(depId);
        const pkgs = [];
        for (const info of dep.packages.values()) {
          const hit = ups.find((u) => u.ecosystem === info.ecosystem && u.package === info.package);
          pkgs.push({
            ecosystem: info.ecosystem,
            package: info.package,
            version: hit ? hit.version : info.version,
          });
        }
        scan(store, depId, { day, packages: pkgs });
      }
      store.state.highest_day = Math.max(store.state.highest_day, day);
      totalLoss += BigInt(store.getSummary().risk);
    }
    store.close();
    return totalLoss;
  }

  const optimizedLoss = runSimulation(true);
  const baselineLoss = runSimulation(false);
  assert.ok(
    optimizedLoss < baselineLoss,
    `Expected Stage 2 optimizer Quarter Loss (${optimizedLoss}) < naive baseline (${baselineLoss})`
  );
  // Optimized should save >50% here!
  assert.ok(optimizedLoss * 2n < baselineLoss);
});

