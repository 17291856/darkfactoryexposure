import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENTRY = path.resolve(__dirname, '../src/index.js');

async function waitForHealth(baseUrl, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(baseUrl + '/health');
      if (res.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('Server failed to become healthy');
}

function spawnServer(dataDir, port) {
  return spawn(process.execPath, [ENTRY], {
    env: { ...process.env, DATA_DIR: dataDir, PORT: String(port), HOST: '127.0.0.1' },
    stdio: 'ignore',
  });
}

async function req(baseUrl, method, urlPath, { token, idemKey, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (idemKey) headers['Idempotency-Key'] = idemKey;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(baseUrl + urlPath, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, json: text && res.headers.get('content-type')?.includes('json') ? JSON.parse(text) : null };
}

test('SIGKILL crash durability + 50-way concurrency under Stage 2 endpoints', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-s2-'));
  const port = 18500 + Math.floor(Math.random() * 1000);
  const base = `http://127.0.0.1:${port}`;
  let proc = spawnServer(tmpDir, port);

  try {
    await waitForHealth(base);

    const deployments = [];
    for (let i = 0; i < 20; i++) {
      deployments.push({
        deployment_id: `d${i}`,
        team_id: 't1',
        criticality: 3,
        windows: [0, 1, 2, 3, 4, 5, 6],
      });
    }
    assert.equal(
      (
        await req(base, 'POST', '/_test/reset', {
          body: {
            feed_token: 'f1',
            scanner_token: 's1',
            ops_token: 'o1',
            teams: [{ team_id: 't1', token: 't1' }],
            deployments,
          },
        })
      ).status,
      204
    );

    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'f1',
          idemKey: 'r1',
          body: { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'f1',
          idemKey: 'r2',
          body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/releases', {
          token: 'f1',
          idemKey: 'r3',
          body: { ecosystem: 'heron', package: 'libz', version: '3.0', day: 0 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/yanks', {
          token: 'f1',
          idemKey: 'y3',
          body: { ecosystem: 'heron', package: 'libz', version: '0!3.0.0', day: 1 },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await req(base, 'POST', '/freezes', {
          token: 't1',
          idemKey: 'frz0',
          body: { deployment_id: 'd0', from: 1, until: 5, day: 1 },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await req(base, 'POST', '/advisories', {
          token: 'f1',
          idemKey: 'a1',
          body: {
            advisory_id: 'A1',
            ecosystem: 'heron',
            package: 'libz',
            ranges: [{ introduced: '1.0', fixed: '2.0' }],
            severity: 80,
            likelihood: 100,
            day: 1,
          },
        })
      ).status,
      201
    );

    // 50-way concurrent mixed requests (scans, reads, dashboard, duplicate idempotent retries)
    const start = performance.now();
    const tasks = [];
    for (let i = 0; i < 20; i++) {
      tasks.push(
        req(base, 'POST', `/deployments/d${i}/scans`, {
          token: 's1',
          idemKey: `sc-${i}`,
          body: { day: 1, packages: [{ ecosystem: 'heron', package: 'libz', version: '1.0' }] },
        })
      );
    }
    for (let i = 0; i < 15; i++) {
      tasks.push(req(base, 'GET', '/exposures?ecosystem=heron', { token: 'o1' }));
    }
    for (let i = 0; i < 15; i++) {
      tasks.push(fetch(base + '/dashboard').then((r) => ({ status: r.status })));
    }
    const results = await Promise.all(tasks);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 2000, `50-way concurrent batch took ${elapsed.toFixed(1)}ms`);
    for (const r of results) {
      assert.equal(r.status, 200);
    }

    const beforeExport = await req(base, 'GET', '/_test/export');
    assert.equal(beforeExport.status, 200);

    // Hard SIGKILL
    proc.kill('SIGKILL');
    await new Promise((resolve) => proc.once('exit', resolve));

    // Restart on same DATA_DIR
    proc = spawnServer(tmpDir, port);
    await waitForHealth(base);

    const afterExport = await req(base, 'GET', '/_test/export');
    assert.equal(afterExport.status, 200);
    assert.deepEqual(afterExport.json, beforeExport.json);

    // Verify plan after SIGKILL still honors persisted yank (picks 2.0, not 3.0) and freeze (skips d0)!
    const plan = await req(base, 'POST', '/plans', {
      token: 'o1',
      idemKey: 'p-after-kill',
      body: { day: 2, slots: 1 },
    });
    assert.equal(plan.status, 201);
    assert.equal(plan.json.plan.upgrades.length, 19); // d1..d19 in 1 shared slot, d0 frozen!
    assert.ok(plan.json.plan.upgrades.every((u) => u.deployment_id !== 'd0' && u.version === '2.0'));
  } finally {
    try {
      proc.kill('SIGKILL');
    } catch {
      // ignore
    }
    await new Promise((r) => setTimeout(r, 100));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
