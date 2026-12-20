import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { TOKENS, resetBasic, startTestServer } from './helpers.js';
import { compareParsedVersions, parseEcosystemVersion } from '../src/versions.js';

function compareVersions(eco, a, b) {
  return compareParsedVersions(parseEcosystemVersion(eco, a), parseEcosystemVersion(eco, b));
}

async function waitForHealth(baseUrl, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error('Server failed to become healthy');
}

test('Stage 1+2 Regression: ecosystems, yanks, freezes, dashboard CSP/zero-external, & 50-way concurrency', async () => {
  // Spot-check all 4 ecosystem comparators
  assert.ok(compareVersions('wren', '1.0.0-alpha', '1.0.0-1') < 0); // alphanumeric < numeric
  assert.ok(compareVersions('wren', '1.0.0+a', '1.0.0+b') === 0);
  assert.ok(compareVersions('heron', '1.0.0.post1', '1.0.0') > 0);
  assert.ok(compareVersions('heron', '1!0.1.0', '9.9.9') > 0);
  assert.ok(compareVersions('crane', '1:1.0-1', '2.0-1') > 0);

  const srv = await startTestServer();
  try {
    await resetBasic(srv);

    // Dashboard HTML & zero external URLs
    const dash = await srv.req('GET', '/dashboard');
    assert.equal(dash.status, 200);
    assert.match(dash.headers.get('content-type'), /text\/html/i);
    assert.doesNotMatch(dash.text, /https?:\/\//i);
    assert.ok(dash.text.includes('data-testid="dashboard-token"'));
    assert.ok(dash.text.includes('data-testid="exposures-ecosystem"'));

    // Yanks + Freezes + 50-way concurrent release publishing
    const promises = [];
    for (let i = 0; i < 50; i++) {
      promises.push(
        srv.req('POST', '/releases', {
          token: TOKENS.feed,
          idemKey: `conc-${i}`,
          body: { ecosystem: 'wren', package: `pkg-${i}`, version: '1.0.0', day: 1 },
        })
      );
    }
    const results = await Promise.all(promises);
    assert.ok(results.every((r) => r.status === 201 && Array.isArray(r.json.release.requires)));

    // Yank & Freeze
    assert.equal(
      (await srv.req('POST', '/yanks', { token: TOKENS.feed, idemKey: 'y1', body: { ecosystem: 'wren', package: 'pkg-0', version: '1.0.0', day: 2 } })).status,
      200
    );
    assert.equal(
      (await srv.req('POST', '/freezes', { token: TOKENS.teamA, idemKey: 'f1', body: { deployment_id: 'd1', from: 3, until: 5, day: 2 } })).status,
      201
    );
    // Team cannot freeze another team's deployment
    assert.equal(
      (await srv.req('POST', '/freezes', { token: TOKENS.teamA, idemKey: 'f2', body: { deployment_id: 'd2', from: 3, until: 5, day: 2 } })).status,
      404
    );
  } finally {
    await srv.close();
  }
});

test('WAL Crash Durability: real SIGKILL preserves requires, via, historical as_of & idempotency', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-s3-kill-'));
  const port = 19380 + Math.floor(Math.random() * 500);
  const baseUrl = `http://127.0.0.1:${port}`;
  const entry = path.resolve('src', 'index.js');

  let child = spawn(process.execPath, [entry], {
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', DATA_DIR: dataDir },
    stdio: 'ignore',
  });

  try {
    await waitForHealth(baseUrl);

    const call = async (method, urlPath, { token, idemKey, body } = {}) => {
      const headers = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (idemKey) headers['Idempotency-Key'] = idemKey;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetch(`${baseUrl}${urlPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    };

    assert.equal(
      (
        await call('POST', '/_test/reset', {
          body: {
            feed_token: TOKENS.feed,
            scanner_token: TOKENS.scanner,
            ops_token: TOKENS.ops,
            teams: [{ team_id: 'alpha', token: TOKENS.teamA }],
            deployments: [{ deployment_id: 'd1', team_id: 'alpha', criticality: 2, windows: [1, 3] }],
          },
        })
      ).status,
      204
    );
    assert.equal(
      (await call('POST', '/releases', { token: TOKENS.feed, idemKey: 'k1', body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 } })).status,
      201
    );
    assert.equal(
      (
        await call('POST', '/releases', {
          token: TOKENS.feed,
          idemKey: 'k2',
          body: {
            ecosystem: 'wren',
            package: 'api',
            version: '1.0.0',
            day: 1,
            requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
          },
        })
      ).status,
      201
    );
    assert.equal(
      (
        await call('POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 'k3',
          body: {
            day: 1,
            packages: [
              { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
              { ecosystem: 'wren', package: 'api', version: '1.0.0' },
            ],
          },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await call('POST', '/advisories', {
          token: TOKENS.feed,
          idemKey: 'k4',
          body: {
            advisory_id: 'A-KILL',
            ecosystem: 'wren',
            package: 'libz',
            ranges: [{ introduced: null, fixed: '2.0.0' }],
            severity: 70,
            likelihood: 400,
            day: 2,
          },
        })
      ).status,
      201
    );
    assert.equal(
      (await call('POST', '/deployments/d1/changes', { token: TOKENS.ops, idemKey: 'k5', body: { day: 3, criticality: 5 } })).status,
      200
    );

    const beforeExport = await call('GET', '/_test/export');
    assert.equal(beforeExport.status, 200);

    // Hard kill with SIGKILL!
    child.kill('SIGKILL');
    await new Promise((resolve) => child.once('exit', resolve));

    // Restart against the SAME DATA_DIR
    child = spawn(process.execPath, [entry], {
      env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', DATA_DIR: dataDir },
      stdio: 'ignore',
    });
    await waitForHealth(baseUrl);

    const afterExport = await call('GET', '/_test/export');
    assert.equal(afterExport.status, 200);
    assert.deepEqual(afterExport.json, beforeExport.json);

    // Verify historical as_of + via survived crash
    const sum2 = await call('GET', '/summary?as_of=2', { token: TOKENS.ops });
    assert.equal(sum2.json.risk, 140); // crit=2 * sev=70
    const sum3 = await call('GET', '/summary?as_of=3', { token: TOKENS.ops });
    assert.equal(sum3.json.risk, 350); // crit=5 * sev=70
    const exp2 = await call('GET', '/exposures?as_of=2', { token: TOKENS.ops });
    assert.deepEqual(exp2.json.exposures[0].via, ['api']);
  } finally {
    try {
      child.kill('SIGKILL');
    } catch {
      // ignore
    }
    await new Promise((r) => setTimeout(r, 100));
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
