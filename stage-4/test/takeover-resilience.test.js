import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TOKENS,
  createTempDir,
  request,
  resetDefault,
  spawnServerProcess,
  startServer,
  waitForHealth,
} from './helpers.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE4_ENTRY = path.resolve(__dirname, '..', 'src', 'index.js');
const STAGE3_ENTRY = path.resolve(__dirname, '..', '..', 'stage-3', 'src', 'index.js');
const STAGE2_ENTRY = path.resolve(__dirname, '..', '..', 'stage-2', 'src', 'index.js');
const STAGE1_ENTRY = path.resolve(__dirname, '..', '..', 'stage-1', 'src', 'index.js');

async function findFreePort() {
  const srv = await startServer();
  const port = srv.port;
  await srv.close();
  return port;
}

describe('Stage 4 Part 8: Live Stage-3/2/1 Takeover, Roundtrip, Concurrency, SIGKILL WAL & Dashboard', () => {
  it('takes over live stage-3 export with min_known_day=H, min_scan_day=H, pre-import as_of + exploited.since, and verbatim idempotency', async () => {
    const s3Dir = createTempDir('s3-takeover-');
    const s3Port = await findFreePort();
    const s3Url = `http://127.0.0.1:${s3Port}`;
    const s3Proc = spawnServerProcess(STAGE3_ENTRY, { port: s3Port, dataDir: s3Dir });
    const s4Srv = await startServer();

    try {
      await waitForHealth(s3Url);
      await resetDefault(s3Url);

      // Build rich Stage 3 state up to highest_day = 20
      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 's3-r1',
        body: {
          ecosystem: 'wren',
          package: 'app',
          version: '1.0.0',
          day: 2,
          requires: [{ package: 'lib', range: { introduced: '1.0.0', fixed: null } }],
        },
      });
      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 's3-r2',
        body: { ecosystem: 'wren', package: 'lib', version: '1.0.0', day: 2 },
      });
      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 's3-r3',
        body: { ecosystem: 'wren', package: 'lib', version: '2.0.0', day: 2 },
      });
      await request(s3Url, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's3-sc1',
        body: {
          day: 5,
          packages: [
            { ecosystem: 'wren', package: 'app', version: '1.0.0' },
            { ecosystem: 'wren', package: 'lib', version: '1.0.0' },
          ],
        },
      });
      const s3Adv = await request(s3Url, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 's3-adv-1',
        body: {
          advisory_id: 'A-S3',
          ecosystem: 'wren',
          package: 'lib',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 70, // 30d SLA -> fix_by = 35
          likelihood: 200,
          day: 5,
        },
      });
      assert.equal(s3Adv.status, 201);
      // Stage-3 advisory response did NOT have amended_day / withdrawn_day
      assert.equal('amended_day' in s3Adv.json.advisory, false);

      // Advance Stage-3 highest_day to 20 with a criticality change on d1
      await request(s3Url, 'POST', '/deployments/d1/changes', {
        token: TOKENS.ops,
        idemKey: 's3-chg-20',
        body: { day: 20, criticality: 5 },
      });

      const exported = await request(s3Url, 'GET', '/_test/export');
      assert.equal(exported.status, 200);
      assert.equal(exported.json.format, 'exposure-stage3-state-v1');

      // Import into Stage 4
      const imp = await request(s4Srv.baseUrl, 'POST', '/_test/import', { body: exported.json });
      assert.equal(imp.status, 204);

      // 1. Verbatim idempotency replay of pre-export Stage-3 request!
      const replayAdv = await request(s4Srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 's3-adv-1',
        body: {
          advisory_id: 'A-S3',
          ecosystem: 'wren',
          package: 'lib',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 70,
          likelihood: 200,
          day: 5,
        },
      });
      assert.equal(replayAdv.status, 201);
      assert.deepEqual(replayAdv.json, s3Adv.json);

      // 2. GET /advisories/A-S3 shows Stage 4 fields amended_day=null, withdrawn_day=null
      const gotAdv = await request(s4Srv.baseUrl, 'GET', '/advisories/A-S3', { token: TOKENS.ops });
      assert.equal(gotAdv.json.advisory.amended_day, null);
      assert.equal(gotAdv.json.advisory.withdrawn_day, null);

      // 3. min_scan_day = 20: late scan dated 19 (within 14 days of 20!) MUST be 409 stale_time!
      const preImportScan = await request(s4Srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's4-scan-19',
        body: { day: 19, packages: [{ ecosystem: 'wren', package: 'lib', version: '2.0.0' }] },
      });
      assert.equal(preImportScan.status, 409);
      assert.equal(preImportScan.json.error.code, 'stale_time');

      // 4. min_known_day = 20: known=19 -> 422 validation_failed!
      const preImportKnown = await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=10&known=19', {
        token: TOKENS.ops,
      });
      assert.equal(preImportKnown.status, 422);

      // 5. Post-import on day 25: flag A-S3 exploited with since=12!
      const flag = await request(s4Srv.baseUrl, 'POST', '/advisories/A-S3/exploited', {
        token: TOKENS.feed,
        idemKey: 's4-flag-25',
        body: { day: 25, since: 12 },
      });
      assert.equal(flag.status, 200);
      assert.equal(flag.json.advisory.exploited_day, 12);

      // as_of=15 & known=20: pre-import day 15 as known at end of day 20 -> NOT exploited yet!
      const exp15K20 = await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=15&known=20', {
        token: TOKENS.ops,
      });
      assert.equal(exp15K20.status, 200);
      assert.equal(exp15K20.json.exposures.length, 1);
      assert.equal(exp15K20.json.exposures[0].exploited, false);
      assert.equal(exp15K20.json.exposures[0].opened_day, 5);
      assert.deepEqual(exp15K20.json.exposures[0].via, ['app']);

      // as_of=15 & known=25 (or without known): exploited IS true!
      const exp15Now = await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=15', {
        token: TOKENS.ops,
      });
      assert.equal(exp15Now.json.exposures[0].exploited, true);

      // Post-import amendment on day 25 raising severity to 95 -> current fix_by = 5 + 7 = 12 (Rule 5),
      // while pre-import as_of=15 STILL has fix_by = 35!
      const am = await request(s4Srv.baseUrl, 'POST', '/advisories/A-S3/amendments', {
        token: TOKENS.feed,
        idemKey: 's4-am-25',
        body: { day: 25, severity: 95 },
      });
      assert.equal(am.status, 200);

      const curExp = await request(s4Srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(curExp.json.exposures[0].opened_day, 5);
      assert.equal(curExp.json.exposures[0].fix_by, 12);
      assert.equal(curExp.json.exposures[0].overdue, true);

      const exp15AfterAm = await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=15', {
        token: TOKENS.ops,
      });
      assert.equal(exp15AfterAm.json.exposures[0].fix_by, 35);
      assert.equal(exp15AfterAm.json.exposures[0].overdue, false);

      // Stage-4 export -> import roundtrip into a fresh server preserves EVERYTHING identically!
      const s4Export = await request(s4Srv.baseUrl, 'GET', '/_test/export');
      assert.equal(s4Export.status, 200);
      assert.equal(s4Export.json.format, 'exposure-stage4-state-v1');

      const s4Srv2 = await startServer();
      try {
        const imp2 = await request(s4Srv2.baseUrl, 'POST', '/_test/import', { body: s4Export.json });
        assert.equal(imp2.status, 204);
        const s4Export2 = await request(s4Srv2.baseUrl, 'GET', '/_test/export');
        assert.deepEqual(s4Export2.json, s4Export.json);

        // Tampered checksum -> 422 without mutating state
        const tampered = structuredClone(s4Export.json);
        tampered.state.highest_day = 999;
        const badImp = await request(s4Srv2.baseUrl, 'POST', '/_test/import', { body: tampered });
        assert.equal(badImp.status, 422);
        const sumStill = await request(s4Srv2.baseUrl, 'GET', '/summary', { token: TOKENS.ops });
        assert.equal(sumStill.json.day, 25);
      } finally {
        await s4Srv2.close();
      }
    } finally {
      s3Proc.kill('SIGKILL');
      await new Promise((resolve) => s3Proc.once('exit', resolve));
      await s4Srv.close();
      fs.rmSync(s3Dir, { recursive: true, force: true });
    }
  });

  it('takes over live stage-2 and stage-1 exports cleanly', async () => {
    for (const [label, entry] of [
      ['stage-2', STAGE2_ENTRY],
      ['stage-1', STAGE1_ENTRY],
    ]) {
      const dir = createTempDir(`${label}-to-s4-`);
      const port = await findFreePort();
      const url = `http://127.0.0.1:${port}`;
      const proc = spawnServerProcess(entry, { port, dataDir: dir });
      const s4Srv = await startServer();
      try {
        await waitForHealth(url);
        await resetDefault(url);
        await request(url, 'POST', '/releases', {
          token: TOKENS.feed,
          idemKey: 'r1',
          body: { package: 'alpha', version: '1.0.0', day: 3 },
        });
        await request(url, 'POST', '/deployments/d1/scans', {
          token: TOKENS.scanner,
          idemKey: 's1',
          body: { day: 3, packages: [{ package: 'alpha', version: '1.0.0' }] },
        });
        await request(url, 'POST', '/advisories', {
          token: TOKENS.feed,
          idemKey: 'a1',
          body: {
            advisory_id: 'A-OLD',
            package: 'alpha',
            ranges: [{ introduced: '1.0.0', fixed: null }],
            severity: 80,
            likelihood: 100,
            day: 4,
          },
        });
        const expDoc = await request(url, 'GET', '/_test/export');
        assert.equal(expDoc.status, 200);

        const imp = await request(s4Srv.baseUrl, 'POST', '/_test/import', { body: expDoc.json });
        assert.equal(imp.status, 204, `import failed for ${label}: ${imp.text}`);

        const exps = await request(s4Srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
        assert.equal(exps.status, 200);
        assert.equal(exps.json.exposures.length, 1);
        assert.equal(exps.json.exposures[0].opened_day, 4);
        assert.equal(exps.json.exposures[0].accepted_until, null);

        // as_of < H (4) -> 422, known < H -> 422, scan < H -> 409
        assert.equal(
          (await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=3', { token: TOKENS.ops })).status,
          422
        );
        assert.equal(
          (
            await request(s4Srv.baseUrl, 'POST', '/deployments/d1/scans', {
              token: TOKENS.scanner,
              idemKey: 'late-3',
              body: { day: 3, packages: [] },
            })
          ).status,
          409
        );
      } finally {
        proc.kill('SIGKILL');
        await new Promise((resolve) => proc.once('exit', resolve));
        await s4Srv.close();
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('survives 50-way concurrent writes, abrupt SIGKILL WAL restart, and serves offline dashboard', async () => {
    const dataDir = createTempDir('s4-wal-');
    const port = await findFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    let proc = spawnServerProcess(STAGE4_ENTRY, { port, dataDir });

    try {
      await waitForHealth(baseUrl);
      await resetDefault(baseUrl);

      // Dashboard check: 200 HTML, zero external http(s) URLs
      const dash = await request(baseUrl, 'GET', '/dashboard');
      assert.equal(dash.status, 200);
      assert.equal(/https?:\/\//i.test(dash.text), false);

      // 50-way concurrent idempotent release publishes + distinct releases
      const burst = [];
      for (let i = 0; i < 25; i++) {
        burst.push(
          request(baseUrl, 'POST', '/releases', {
            token: TOKENS.feed,
            idemKey: 'shared-rel-key',
            body: { package: 'burst', version: '1.0.0', day: 2 },
          })
        );
        burst.push(
          request(baseUrl, 'POST', '/releases', {
            token: TOKENS.feed,
            idemKey: `uniq-rel-${i}`,
            body: { package: 'burst', version: `1.${i + 1}.0`, day: 2 },
          })
        );
      }
      const burstRes = await Promise.all(burst);
      for (const r of burstRes) {
        assert.equal(r.status, 201);
      }

      // Create exposure, amendment, acceptance, and late scan before SIGKILL
      await request(baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'wal-s1',
        body: { day: 10, packages: [{ package: 'burst', version: '1.0.0' }] },
      });
      await request(baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'wal-a1',
        body: {
          advisory_id: 'A-WAL',
          package: 'burst',
          ranges: [{ introduced: '1.0.0', fixed: '1.5.0' }],
          severity: 70,
          likelihood: 300,
          day: 10,
        },
      });
      await request(baseUrl, 'POST', '/advisories/A-WAL/amendments', {
        token: TOKENS.feed,
        idemKey: 'wal-am1',
        body: { day: 12, severity: 95 },
      });
      await request(baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'wal-acc1',
        body: { deployment_id: 'd1', advisory_id: 'A-WAL', until: 30, day: 12 },
      });
      await request(baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'wal-late',
        body: { day: 4, packages: [{ package: 'burst', version: '1.0.0' }] },
      });

      const beforeKill = await request(baseUrl, 'GET', '/_test/export');
      assert.equal(beforeKill.status, 200);

      // Abrupt SIGKILL
      proc.kill('SIGKILL');
      await new Promise((resolve) => proc.once('exit', resolve));

      // Restart against same SQLite WAL directory
      proc = spawnServerProcess(STAGE4_ENTRY, { port, dataDir });
      await waitForHealth(baseUrl);

      const afterKill = await request(baseUrl, 'GET', '/_test/export');
      assert.equal(afterKill.status, 200);
      assert.deepEqual(afterKill.json, beforeKill.json);

      // Verify post-restart queries work identically
      const exps = await request(baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(exps.json.exposures.length, 1);
      assert.equal(exps.json.exposures[0].opened_day, 10); // adv published day 10; late scan was day 4 before pub
      assert.equal(exps.json.exposures[0].accepted_until, 30);
      assert.equal(exps.json.exposures[0].overdue, false);
    } finally {
      proc.kill('SIGKILL');
      await new Promise((resolve) => proc.once('exit', resolve));
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  });
});
