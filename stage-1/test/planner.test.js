import test from 'node:test';
import assert from 'node:assert/strict';
import { ExposureStore } from '../src/store.js';
import { computeOptimizedPlan } from '../src/planner.js';
import {
  cmpStr,
  compareVersionStr,
  compileRange,
  hashRequest,
  versionInRanges,
  parseVersion,
} from '../src/validation.js';

function setupBaseStore() {
  const store = new ExposureStore(':memory:');
  store.reset({
    feed_token: 'f',
    scanner_token: 's',
    ops_token: 'o',
    teams: [{ team_id: 't1', token: 't1' }],
    deployments: [
      { deployment_id: 'd-weekly', team_id: 't1', criticality: 3, windows: [0] },
      { deployment_id: 'd-daily', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd-multi', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd-offwin', team_id: 't1', criticality: 5, windows: [2] },
    ],
  });
  return store;
}

const feed = { type: 'feed', callerId: 'feed' };
const scanner = { type: 'scanner', callerId: 'scanner' };
const ops = { type: 'ops', callerId: 'ops' };

test('Planner obeys Rules 3 & 4 strictly, avoids opening new exposures, and prefers multi-advisory & weekly-window cliff savings', () => {
  const store = setupBaseStore();
  try {
    // Releases for pkg-a: 1.0.0, 1.1.0 (opens new A-trap), 1.2.0 (clean)
    for (const v of ['1.0.0', '1.1.0', '1.2.0']) {
      store.publishRelease(feed, `rel-a-${v}`, hashRequest('/releases', { package: 'pkg-a', version: v, day: 0 }), {
        pkg: 'pkg-a',
        version: v,
        day: 0,
      });
    }
    // Releases for pkg-b: 1.0.0, 2.0.0
    for (const v of ['1.0.0', '2.0.0']) {
      store.publishRelease(feed, `rel-b-${v}`, hashRequest('/releases', { package: 'pkg-b', version: v, day: 0 }), {
        pkg: 'pkg-b',
        version: v,
        day: 0,
      });
    }

    // Advisories on pkg-a:
    // A1: [1.0.0, 1.1.0) sev 80
    // A2: [1.0.0, 1.2.0) sev 80
    // A-trap: [1.1.0, 1.2.0) sev 95 (trap if upgrading only to 1.1.0!)
    store.publishAdvisory(feed, 'adv-1', hashRequest('/advisories', { id: 1 }), {
      advisory_id: 'A1',
      pkg: 'pkg-a',
      ranges: [compileRange({ introduced: '1.0.0', fixed: '1.1.0' })],
      severity: 80,
      likelihood: 100,
      day: 0,
    });
    store.publishAdvisory(feed, 'adv-2', hashRequest('/advisories', { id: 2 }), {
      advisory_id: 'A2',
      pkg: 'pkg-a',
      ranges: [compileRange({ introduced: '1.0.0', fixed: '1.2.0' })],
      severity: 80,
      likelihood: 100,
      day: 0,
    });
    store.publishAdvisory(feed, 'adv-trap', hashRequest('/advisories', { id: 3 }), {
      advisory_id: 'A-trap',
      pkg: 'pkg-a',
      ranges: [compileRange({ introduced: '1.1.0', fixed: '1.2.0' })],
      severity: 95,
      likelihood: 500,
      day: 0,
    });

    // Advisory on pkg-b: B1 [1.0.0, 2.0.0) sev 80
    store.publishAdvisory(feed, 'adv-b1', hashRequest('/advisories', { id: 4 }), {
      advisory_id: 'B1',
      pkg: 'pkg-b',
      ranges: [compileRange({ introduced: '1.0.0', fixed: '2.0.0' })],
      severity: 80,
      likelihood: 100,
      day: 0,
    });

    // Scans on day 0:
    // d-weekly runs pkg-b@1.0.0 (weekly window -> gap 7 days!)
    // d-daily runs pkg-b@1.0.0 (daily window -> gap 1 day!)
    // d-multi runs pkg-a@1.0.0 (2 open exposures A1 & A2, daily window -> gap 1 day, 2x advisories)
    // d-offwin runs pkg-b@1.0.0 (window=[2], NOT eligible on day 0!)
    for (const [depId, pkg] of [
      ['d-weekly', 'pkg-b'],
      ['d-daily', 'pkg-b'],
      ['d-multi', 'pkg-a'],
      ['d-offwin', 'pkg-b'],
    ]) {
      store.submitScan(scanner, `scan-${depId}`, hashRequest(`/deployments/${depId}/scans`, { depId }), depId, {
        day: 0,
        packages: [{ package: pkg, version: '1.0.0' }],
      });
    }

    // With slots=1 on day 0: d-weekly has 7x horizon saving (gap=7) vs d-multi (2 advisories * gap=1) vs d-daily (1 * gap=1).
    const plan1 = computeOptimizedPlan(store.state, 0, 1);
    assert.equal(plan1.length, 1);
    assert.deepEqual(plan1[0], { deployment_id: 'd-weekly', package: 'pkg-b', version: '2.0.0' });

    // With slots=2 on day 0: picks d-weekly AND d-multi (closing 2 advisories at 1.2.0, avoiding 1.1.0 trap!)
    const plan2 = computeOptimizedPlan(store.state, 0, 2);
    assert.equal(plan2.length, 2);
    assert.deepEqual(plan2, [
      { deployment_id: 'd-multi', package: 'pkg-a', version: '1.2.0' },
      { deployment_id: 'd-weekly', package: 'pkg-b', version: '2.0.0' },
    ]);

    // With slots=10 on day 0: Rule 4 -> fills all 3 eligible (never d-offwin because window=[2])
    const planAll = computeOptimizedPlan(store.state, 0, 10);
    assert.equal(planAll.length, 3);
    assert.deepEqual(
      planAll.map((u) => u.deployment_id),
      ['d-daily', 'd-multi', 'd-weekly']
    );

    // Plan does NOT mutate what deployments run (Rule 1)
    const res = store.createPlan(ops, 'plan-day0', hashRequest('/plans', { day: 0, slots: 2 }), {
      day: 0,
      slots: 2,
    });
    assert.equal(res.status, 201);
    assert.equal(store.state.deployments.get('d-weekly').packages.get('pkg-b').version, '1.0.0');

    // Repeat plan on same day -> 409 already_planned
    const dup = store.createPlan(ops, 'plan-day0-dup', hashRequest('/plans', { day: 0, slots: 1 }), {
      day: 0,
      slots: 1,
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.body.error.code, 'already_planned');
  } finally {
    store.close();
  }
});

test('Planner obeys Rule 4 even when only available upgrade opens another exposure or closes severity=0 exposure', () => {
  const store = new ExposureStore(':memory:');
  try {
    store.reset({
      feed_token: 'f',
      scanner_token: 's',
      ops_token: 'o',
      teams: [{ team_id: 't1', token: 't1' }],
      deployments: [
        { deployment_id: 'd1', team_id: 't1', criticality: 1, windows: [0] },
        { deployment_id: 'd2', team_id: 't1', criticality: 1, windows: [0] },
      ],
    });
    for (const [pkg, vers] of [
      ['pkg-trap', ['1.0.0', '1.1.0']],
      ['pkg-zero', ['1.0.0', '1.1.0']],
    ]) {
      for (const v of vers) {
        store.publishRelease(feed, `r-${pkg}-${v}`, hashRequest('/releases', { pkg, v }), {
          pkg,
          version: v,
          day: 0,
        });
      }
    }
    // pkg-trap: 1.0.0 has A-low (sev 10), 1.1.0 closes A-low but opens A-high (sev 95)
    store.publishAdvisory(feed, 'a-low', hashRequest('/advisories', { a: 1 }), {
      advisory_id: 'A-low',
      pkg: 'pkg-trap',
      ranges: [compileRange({ introduced: '1.0.0', fixed: '1.1.0' })],
      severity: 10,
      likelihood: 0,
      day: 0,
    });
    store.publishAdvisory(feed, 'a-high', hashRequest('/advisories', { a: 2 }), {
      advisory_id: 'A-high',
      pkg: 'pkg-trap',
      ranges: [compileRange({ introduced: '1.1.0', fixed: null })],
      severity: 95,
      likelihood: 500,
      day: 0,
    });
    // pkg-zero: severity 0 open exposure
    store.publishAdvisory(feed, 'a-zero', hashRequest('/advisories', { a: 3 }), {
      advisory_id: 'A-zero',
      pkg: 'pkg-zero',
      ranges: [compileRange({ introduced: '1.0.0', fixed: '1.1.0' })],
      severity: 0,
      likelihood: 0,
      day: 0,
    });

    store.submitScan(scanner, 's1', hashRequest('/deployments/d1/scans', { s: 1 }), 'd1', {
      day: 0,
      packages: [{ package: 'pkg-trap', version: '1.0.0' }],
    });
    store.submitScan(scanner, 's2', hashRequest('/deployments/d2/scans', { s: 2 }), 'd2', {
      day: 0,
      packages: [{ package: 'pkg-zero', version: '1.0.0' }],
    });

    // slots=1: picks d2 (netSaving=0 > negative netSaving of d1!)
    const p1 = computeOptimizedPlan(store.state, 0, 1);
    assert.deepEqual(p1, [{ deployment_id: 'd2', package: 'pkg-zero', version: '1.1.0' }]);

    // slots=2: MUST include d1 as well to obey Rule 4!
    const p2 = computeOptimizedPlan(store.state, 0, 2);
    assert.equal(p2.length, 2);
    assert.deepEqual(
      p2.map((u) => u.deployment_id),
      ['d1', 'd2']
    );
  } finally {
    store.close();
  }
});

test('Quarter Loss simulation: optimized planner strictly beats naive single-exposure baseline', () => {
  // Compare optimized planner vs a naive starting policy (pick highest single-exposure day-0 weight, lowest fixing version)
  // over a 35-day simulation with weekly vs daily windows, multi-advisory packages, and approaching fix_by cliffs.
  function runSim(useOptimized) {
    const store = new ExposureStore(':memory:');
    try {
      const deployments = [];
      for (let i = 0; i < 12; i++) {
        deployments.push({
          deployment_id: `d${String(i).padStart(2, '0')}`,
          team_id: 't1',
          criticality: (i % 5) + 1,
          windows: i % 2 === 0 ? [0] : [0, 1, 2, 3, 4, 5, 6],
        });
      }
      store.reset({
        feed_token: 'f',
        scanner_token: 's',
        ops_token: 'o',
        teams: [{ team_id: 't1', token: 't1' }],
        deployments,
      });

      const pkgs = ['pkg-0', 'pkg-1', 'pkg-2', 'pkg-3'];
      for (const pkg of pkgs) {
        for (const v of ['1.0.0', '1.1.0', '1.2.0']) {
          store.publishRelease(feed, `rel-${pkg}-${v}`, hashRequest('/releases', { pkg, v }), {
            pkg,
            version: v,
            day: 0,
          });
        }
      }

      // Multi-advisory stack on pkg-0, high-severity approaching cliff on pkg-1, high-likelihood on pkg-2, single medium on pkg-3
      const advSpecs = [
        { id: 'A0a', pkg: 'pkg-0', fixed: '1.2.0', sev: 70, lik: 300 },
        { id: 'A0b', pkg: 'pkg-0', fixed: '1.2.0', sev: 70, lik: 300 },
        { id: 'A0c', pkg: 'pkg-0', fixed: '1.1.0', sev: 60, lik: 200 },
        { id: 'A1', pkg: 'pkg-1', fixed: '1.2.0', sev: 92, lik: 100 }, // fix_by = +7!
        { id: 'A2', pkg: 'pkg-2', fixed: '1.2.0', sev: 80, lik: 900 }, // gets exploited on day 4!
        { id: 'A3', pkg: 'pkg-3', fixed: '1.2.0', sev: 50, lik: 50 },
      ];
      for (const a of advSpecs) {
        store.publishAdvisory(feed, `adv-${a.id}`, hashRequest('/advisories', { a }), {
          advisory_id: a.id,
          pkg: a.pkg,
          ranges: [compileRange({ introduced: '1.0.0', fixed: a.fixed })],
          severity: a.sev,
          likelihood: a.lik,
          day: 0,
        });
      }

      for (const dep of deployments) {
        store.submitScan(scanner, `init-${dep.deployment_id}`, hashRequest(`/deployments/${dep.deployment_id}/scans`, { d: dep.deployment_id }), dep.deployment_id, {
          day: 0,
          packages: pkgs.map((p) => ({ package: p, version: '1.0.0' })),
        });
      }

      let quarterLoss = 0n;
      for (let day = 0; day < 35; day++) {
        if (day === 4) {
          store.markAdvisoryExploited(feed, 'exp-A2', hashRequest('/advisories/A2/exploited', { day: 4 }), 'A2', { day: 4 });
        }

        const slots = 2;
        let upgrades;
        if (useOptimized) {
          upgrades = computeOptimizedPlan(store.state, day, slots);
        } else {
          // Naive baseline: score each exposure individually by day-0 weight, pick lowest fixing version
          const dow = day % 7;
          const seen = new Set();
          const exps = [];
          for (const exp of store.state.exposures.values()) {
            const dep = store.state.deployments.get(exp.deployment_id);
            if (!dep.windows.includes(dow)) continue;
            const adv = store.state.advisories.get(exp.advisory_id);
            const w =
              dep.criticality *
              adv.severity *
              (adv.exploited_day !== null ? 10 : 1) *
              (day > exp.fix_by ? 5 : 1);
            exps.push({ exp, dep, adv, w });
          }
          exps.sort(
            (a, b) =>
              b.w - a.w ||
              cmpStr(a.exp.deployment_id, b.exp.deployment_id) ||
              cmpStr(a.exp.advisory_id, b.exp.advisory_id)
          );
          upgrades = [];
          for (const item of exps) {
            if (upgrades.length >= slots) break;
            const dpKey = `${item.dep.deployment_id}\0${item.adv.package}`;
            if (seen.has(dpKey)) continue;
            const cur = item.dep.packages.get(item.adv.package).version;
            const rels = Array.from(store.state.releasesByPackage.get(item.adv.package).values())
              .map((r) => r.version)
              .filter((v) => compareVersionStr(v, cur) > 0 && !versionInRanges(parseVersion(v), item.adv.ranges))
              .sort(compareVersionStr);
            if (rels.length > 0) {
              seen.add(dpKey);
              upgrades.push({
                deployment_id: item.dep.deployment_id,
                package: item.adv.package,
                version: rels[0],
              });
            }
          }
        }

        // Verify Rule 3 on every generated upgrade
        for (const u of upgrades) {
          const dep = store.state.deployments.get(u.deployment_id);
          assert.ok(dep.windows.includes(day % 7));
          const cur = dep.packages.get(u.package).version;
          assert.equal(compareVersionStr(u.version, cur), 1);
        }

        // Apply upgrades via scans on `day`
        const byDep = new Map();
        for (const u of upgrades) {
          let list = byDep.get(u.deployment_id);
          if (!list) {
            list = [];
            byDep.set(u.deployment_id, list);
          }
          list.push(u);
        }
        for (const [depId, ups] of byDep.entries()) {
          const dep = store.state.deployments.get(depId);
          const nextPkgs = new Map();
          for (const [p, info] of dep.packages.entries()) nextPkgs.set(p, info.version);
          for (const u of ups) nextPkgs.set(u.package, u.version);
          const arr = Array.from(nextPkgs.entries())
            .map(([p, v]) => ({ package: p, version: v }))
            .sort((a, b) => cmpStr(a.package, b.package));
          store.submitScan(scanner, `sim-d${day}-${depId}`, hashRequest(`/deployments/${depId}/scans`, { day, depId, arr }), depId, {
            day,
            packages: arr,
          });
        }

        // Advance day via summary-consistent day weight
        store.state.highest_day = Math.max(store.state.highest_day, day);
        quarterLoss += BigInt(store.getSummary().risk);
      }
      return quarterLoss;
    } finally {
      store.close();
    }
  }

  const lossBaseline = runSim(false);
  const lossOptimized = runSim(true);
  assert.ok(
    lossOptimized < lossBaseline,
    `Expected optimized Quarter Loss (${lossOptimized}) < baseline (${lossBaseline})`
  );
});
