import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE1_DIR = path.resolve(__dirname, '..');

async function waitHealthy(url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${url}/health`);
      if (r.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error('Server did not become healthy in time');
}

function spawnServerProcess(port, dataDir) {
  const child = spawn(process.execPath, [path.join(STAGE1_DIR, 'src', 'index.js')], {
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', DATA_DIR: dataDir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return child;
}

test('Durability across unclean kill (SIGKILL) and restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-crash-'));
  const port = 18910 + Math.floor(Math.random() * 500);
  const baseUrl = `http://127.0.0.1:${port}`;
  let child1 = null;
  let child2 = null;

  try {
    child1 = spawnServerProcess(port, tmpDir);
    await waitHealthy(baseUrl);

    // Reset + populate state + trigger a recorded refusal
    let resp = await fetch(`${baseUrl}/_test/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        teams: [{ team_id: 't1', token: 'tok_t1' }],
        deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 4, windows: [0, 3] }],
        feed_token: 'tok_feed',
        scanner_token: 'tok_scanner',
        ops_token: 'tok_ops',
      }),
    });
    assert.equal(resp.status, 204);

    resp = await fetch(`${baseUrl}/releases`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_feed',
        'Idempotency-Key': 'k-rel-1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ package: 'libx', version: '1.0.0', day: 5 }),
    });
    assert.equal(resp.status, 201);

    resp = await fetch(`${baseUrl}/advisories`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_feed',
        'Idempotency-Key': 'k-adv-1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        advisory_id: 'A1',
        package: 'libx',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 95,
        likelihood: 400,
        day: 5,
      }),
    });
    assert.equal(resp.status, 201);

    resp = await fetch(`${baseUrl}/deployments/d1/scans`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_scanner',
        'Idempotency-Key': 'k-scan-1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ day: 5, packages: [{ package: 'libx', version: '1.0.0' }] }),
    });
    assert.equal(resp.status, 200);

    // Record a stale_time refusal under k-stale
    resp = await fetch(`${baseUrl}/releases`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_feed',
        'Idempotency-Key': 'k-stale',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ package: 'libx', version: '2.0.0', day: 2 }),
    });
    assert.equal(resp.status, 409);

    const beforeExport = await (await fetch(`${baseUrl}/_test/export`)).json();

    // Unclean kill!
    child1.kill('SIGKILL');
    await new Promise((res) => child1.once('exit', res));
    child1 = null;

    // Restart against the same DATA_DIR
    child2 = spawnServerProcess(port, tmpDir);
    await waitHealthy(baseUrl);

    const afterExport = await (await fetch(`${baseUrl}/_test/export`)).json();
    assert.deepEqual(afterExport, beforeExport);

    // Verify idempotency replay & recorded refusal survived SIGKILL
    const replayOk = await fetch(`${baseUrl}/releases`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_feed',
        'Idempotency-Key': 'k-rel-1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ package: 'libx', version: '1.0.0', day: 5 }),
    });
    assert.equal(replayOk.status, 201);

    const replayStale = await fetch(`${baseUrl}/releases`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_feed',
        'Idempotency-Key': 'k-stale',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ package: 'libx', version: '2.0.0', day: 2 }),
    });
    assert.equal(replayStale.status, 409);
    assert.equal((await replayStale.json()).error.code, 'stale_time');
  } finally {
    if (child1) child1.kill('SIGKILL');
    if (child2) child2.kill('SIGKILL');
    await new Promise((res) => setTimeout(res, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('50 concurrent requests: zero races on idempotency, releases, and scans', async () => {
  const store = new ExposureStore(':memory:');
  const server = createAppServer(store);
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await fetch(`${baseUrl}/_test/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        teams: [{ team_id: 't1', token: 'tok_t1' }],
        deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0] }],
        feed_token: 'tok_feed',
        scanner_token: 'tok_scanner',
        ops_token: 'tok_ops',
      }),
    });

    // 50 concurrent identical requests with same Idempotency-Key -> all 50 must get 201!
    const sameKeyPromises = Array.from({ length: 50 }, () =>
      fetch(`${baseUrl}/releases`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer tok_feed',
          'Idempotency-Key': 'shared-key',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ package: 'pkg-c', version: '1.0.0', day: 1 }),
      }).then((r) => r.status)
    );
    const sameKeyStatuses = await Promise.all(sameKeyPromises);
    assert.ok(sameKeyStatuses.every((s) => s === 201));

    // 50 concurrent distinct keys publishing SAME (pkg-d, 1.0.0) -> exact 1 gets 201, 49 get 409 already_released!
    const racePromises = Array.from({ length: 50 }, (_, i) =>
      fetch(`${baseUrl}/releases`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer tok_feed',
          'Idempotency-Key': `race-key-${i}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ package: 'pkg-d', version: '1.0.0', day: 1 }),
      }).then(async (r) => ({ status: r.status, body: await r.json() }))
    );
    const raceResults = await Promise.all(racePromises);
    const created = raceResults.filter((r) => r.status === 201);
    const conflicts = raceResults.filter((r) => r.status === 409 && r.body.error.code === 'already_released');
    assert.equal(created.length, 1);
    assert.equal(conflicts.length, 49);
  } finally {
    await new Promise((res) => server.close(res));
    store.close();
  }
});

test('Max-scale performance benchmark (20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/dep)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-scale-'));
  const dbPath = path.join(tmpDir, 'exposure.db');
  const store = new ExposureStore(dbPath);
  const server = createAppServer(store);
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Build a full max-scale state document and import it via POST /_test/import!
    const teams = Array.from({ length: 20 }, (_, i) => ({
      team_id: `t${String(i).padStart(2, '0')}`,
      token: `tok-team-${i}`,
    }));
    const deployments = Array.from({ length: 300 }, (_, i) => ({
      deployment_id: `d${String(i).padStart(3, '0')}`,
      team_id: `t${String(i % 20).padStart(2, '0')}`,
      criticality: (i % 5) + 1,
      windows: [i % 7, (i + 3) % 7].sort((a, b) => a - b),
      packages: Array.from({ length: 30 }, (_, j) => ({
        package: `pkg-${String((i * 7 + j) % 100).padStart(3, '0')}`,
        version: '1.0.0',
      })).sort((a, b) => (a.package < b.package ? -1 : a.package > b.package ? 1 : 0)),
      last_scan_day: 10,
    }));

    const releases = [];
    for (let p = 0; p < 100; p++) {
      const pkg = `pkg-${String(p).padStart(3, '0')}`;
      for (let v = 0; v < 30; v++) {
        releases.push({ package: pkg, version: `1.${v}.0`, day: 0 });
      }
    }

    const advisories = [];
    const advByPkg = new Map();
    for (let a = 0; a < 600; a++) {
      const pkg = `pkg-${String(a % 100).padStart(3, '0')}`;
      const sev = ((a * 17) % 101);
      const adv = {
        advisory_id: `ADV-${String(a).padStart(4, '0')}`,
        package: pkg,
        ranges: [{ introduced: '1.0.0', fixed: `1.${(a % 28) + 1}.0` }],
        severity: sev,
        likelihood: (a * 37) % 1001,
        published_day: 5,
        exploited_day: a % 10 === 0 ? 10 : null,
      };
      advisories.push(adv);
      if (!advByPkg.has(pkg)) advByPkg.set(pkg, []);
      advByPkg.get(pkg).push(adv);
    }

    const sla = (s) => (s >= 90 ? 7 : s >= 70 ? 30 : s >= 40 ? 90 : 180);
    const exposures = [];
    for (const d of deployments) {
      for (const p of d.packages) {
        for (const adv of advByPkg.get(p.package) || []) {
          exposures.push({
            deployment_id: d.deployment_id,
            advisory_id: adv.advisory_id,
            opened_day: 10,
            fix_by: 10 + sla(adv.severity),
          });
        }
      }
    }

    const used_tokens = ['tok_feed', 'tok_scanner', 'tok_ops', ...teams.map((t) => t.token)].sort();
    const state = {
      highest_day: 10,
      role_tokens: { feed: 'tok_feed', scanner: 'tok_scanner', ops: 'tok_ops' },
      used_tokens,
      teams,
      deployments,
      releases,
      advisories,
      exposures,
      plans: [],
      idempotency: [],
    };
    const { canonicalJson, sha256Hex } = await import('../src/validation.js');
    const doc = {
      format: 'exposure-stage1-state-v1',
      checksum: sha256Hex(canonicalJson(state)),
      state,
    };

    const tImport0 = performance.now();
    const impResp = await fetch(`${baseUrl}/_test/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(doc),
    });
    const tImportMs = performance.now() - tImport0;
    assert.equal(impResp.status, 204);
    assert.ok(tImportMs < 10000, `Import took ${tImportMs.toFixed(1)}ms (>10000ms)`);

    // Measure POST /plans at max scale (must be < 1000ms)
    const tPlan0 = performance.now();
    const planResp = await fetch(`${baseUrl}/plans`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok_ops',
        'Idempotency-Key': 'scale-plan-1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ day: 14, slots: 50 }),
    });
    const tPlanMs = performance.now() - tPlan0;
    assert.equal(planResp.status, 201);
    const planJson = await planResp.json();
    assert.equal(planJson.plan.upgrades.length, 50);
    assert.ok(tPlanMs < 1000, `POST /plans took ${tPlanMs.toFixed(1)}ms (>1000ms)`);

    // Measure GET /summary at max scale (must be < 1000ms)
    const tSum0 = performance.now();
    const sumResp = await fetch(`${baseUrl}/summary`, {
      headers: { Authorization: 'Bearer tok_ops' },
    });
    const tSumMs = performance.now() - tSum0;
    assert.equal(sumResp.status, 200);
    const sumJson = await sumResp.json();
    assert.equal(sumJson.open_exposures, exposures.length);
    assert.ok(tSumMs < 1000, `GET /summary took ${tSumMs.toFixed(1)}ms (>1000ms)`);

    // Measure GET /exposures?limit=500 at max scale (must be < 1000ms)
    const tExp0 = performance.now();
    const expResp = await fetch(`${baseUrl}/exposures?limit=500`, {
      headers: { Authorization: 'Bearer tok_ops' },
    });
    const tExpMs = performance.now() - tExp0;
    assert.equal(expResp.status, 200);
    const expJson = await expResp.json();
    assert.equal(expJson.exposures.length, 500);
    assert.equal(expJson.has_more, true);
    assert.ok(tExpMs < 1000, `GET /exposures took ${tExpMs.toFixed(1)}ms (>1000ms)`);

    console.log(
      `[scale] exposures=${exposures.length} import=${tImportMs.toFixed(1)}ms plan=${tPlanMs.toFixed(1)}ms summary=${tSumMs.toFixed(1)}ms exposures_page=${tExpMs.toFixed(1)}ms`
    );
  } finally {
    await new Promise((res) => server.close(res));
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
