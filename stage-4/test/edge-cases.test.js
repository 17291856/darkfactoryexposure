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
const STAGE3_ENTRY = path.resolve(__dirname, '..', '..', 'stage-3', 'src', 'index.js');

async function findFreePort() {
  const srv = await startServer();
  const port = srv.port;
  await srv.close();
  return port;
}

describe('Stage 4 Edge Cases & Cross-Feature Interactions', () => {
  it('combines late scan + earlier range widening amendment + known cutoff accurately', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r1',
        body: { ecosystem: 'wren', package: 'libx', version: '1.3.0', day: 1 },
      });
      // Day 1: A1 covers [1.0.0, 1.2.0) — does NOT match 1.3.0
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a1',
        body: {
          advisory_id: 'A1',
          ecosystem: 'wren',
          package: 'libx',
          ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
          severity: 90,
          likelihood: 200,
          day: 1,
        },
      });
      // Day 5: A1 widened to [1.0.0, 1.5.0) — now matches 1.3.0!
      await request(srv.baseUrl, 'POST', '/advisories/A1/amendments', {
        token: TOKENS.feed,
        idemKey: 'am5',
        body: { day: 5, ranges: [{ introduced: '1.0.0', fixed: '1.5.0' }] },
      });
      // Day 10: first scan of d1 running 1.3.0 -> opens day 10
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc10',
        body: { day: 10, packages: [{ ecosystem: 'wren', package: 'libx', version: '1.3.0' }] },
      });
      // Day 12: advance clock and submit late scan for day 3 running 1.3.0!
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r12',
        body: { ecosystem: 'wren', package: 'libx', version: '2.0.0', day: 12 },
      });
      const late3 = await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc3',
        body: { day: 3, packages: [{ ecosystem: 'wren', package: 'libx', version: '1.3.0' }] },
      });
      assert.equal(late3.status, 200);
      assert.equal(late3.json.deployment.last_scan_day, 10);

      // On day 3, 1.3.0 was NOT affected; on day 5, amendment widened to include 1.3.0 -> opened_day = 5!
      const cur = await request(srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(cur.json.exposures.length, 1);
      assert.equal(cur.json.exposures[0].opened_day, 5);
      assert.equal(cur.json.exposures[0].fix_by, 12); // 5 + 7

      // as_of=4: NOT exposed (amendment happened on day 5!)
      const day4 = await request(srv.baseUrl, 'GET', '/exposures?as_of=4', { token: TOKENS.ops });
      assert.equal(day4.json.exposures.length, 0);

      // as_of=10&known=10: before day-12 late scan arrived -> opened_day = 10!
      const day10K10 = await request(srv.baseUrl, 'GET', '/exposures?as_of=10&known=10', {
        token: TOKENS.ops,
      });
      assert.equal(day10K10.json.exposures.length, 1);
      assert.equal(day10K10.json.exposures[0].opened_day, 10);
      assert.equal(day10K10.json.exposures[0].fix_by, 17);
    } finally {
      await srv.close();
    }
  });

  it('tracks Rule 5 fix_by across multiple severity amendments up and down', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r1',
        body: { package: 'svc', version: '1.0.0', day: 1 },
      });
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's1',
        body: { day: 1, packages: [{ package: 'svc', version: '1.0.0' }] },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a1',
        body: {
          advisory_id: 'A-SEV',
          package: 'svc',
          ranges: [{ introduced: '1.0.0', fixed: null }],
          severity: 40, // 90d SLA -> fix_by = 91
          likelihood: 100,
          day: 1,
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories/A-SEV/amendments', {
        token: TOKENS.feed,
        idemKey: 'am10',
        body: { day: 10, severity: 90 }, // 7d SLA -> fix_by = 8 -> overdue!
      });
      await request(srv.baseUrl, 'POST', '/advisories/A-SEV/amendments', {
        token: TOKENS.feed,
        idemKey: 'am12',
        body: { day: 12, severity: 70 }, // 30d SLA -> fix_by = 31 -> not overdue!
      });

      const d5 = await request(srv.baseUrl, 'GET', '/exposures?as_of=5', { token: TOKENS.ops });
      assert.equal(d5.json.exposures[0].fix_by, 91);
      assert.equal(d5.json.exposures[0].overdue, false);

      const d10 = await request(srv.baseUrl, 'GET', '/exposures?as_of=10', { token: TOKENS.ops });
      assert.equal(d10.json.exposures[0].fix_by, 8);
      assert.equal(d10.json.exposures[0].overdue, true);

      const d12 = await request(srv.baseUrl, 'GET', '/exposures?as_of=12', { token: TOKENS.ops });
      assert.equal(d12.json.exposures[0].fix_by, 31);
      assert.equal(d12.json.exposures[0].overdue, false);
    } finally {
      await srv.close();
    }
  });

  it('handles Rule 3 multi-package companion upgrade with mixed accepted + unaccepted exposures on same package', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-app-1',
        body: {
          ecosystem: 'wren',
          package: 'app',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'lib', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
        },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-app-2',
        body: {
          ecosystem: 'wren',
          package: 'app',
          version: '2.0.0',
          day: 1,
          requires: [{ package: 'lib', range: { introduced: '2.0.0', fixed: null } }],
        },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-lib-1',
        body: { ecosystem: 'wren', package: 'lib', version: '1.0.0', day: 1 },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-lib-2',
        body: { ecosystem: 'wren', package: 'lib', version: '2.0.0', day: 1 },
      });

      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc1',
        body: {
          day: 1,
          packages: [
            { ecosystem: 'wren', package: 'app', version: '1.0.0' },
            { ecosystem: 'wren', package: 'lib', version: '1.0.0' },
          ],
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a1',
        body: {
          advisory_id: 'A1',
          ecosystem: 'wren',
          package: 'lib',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 90,
          likelihood: 300,
          day: 1,
        },
      });

      // Accept ONLY A1 until day 40 -> plan on day 2 with 5 slots should schedule NOTHING!
      await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'acc1',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 40, day: 2 },
      });
      const p2 = await request(srv.baseUrl, 'POST', '/plans', {
        token: TOKENS.ops,
        idemKey: 'p2',
        body: { day: 2, slots: 5 },
      });
      assert.equal(p2.status, 201);
      assert.deepEqual(p2.json.plan.upgrades, []);

      // Day 3: publish unaccepted A2 on lib@1.0.0 -> plan on day 3 MUST schedule coordinated [app@2.0.0, lib@2.0.0]!
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a2',
        body: {
          advisory_id: 'A2',
          ecosystem: 'wren',
          package: 'lib',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 60,
          likelihood: 100,
          day: 3,
        },
      });
      const p3 = await request(srv.baseUrl, 'POST', '/plans', {
        token: TOKENS.ops,
        idemKey: 'p3',
        body: { day: 3, slots: 5 },
      });
      assert.equal(p3.status, 201);
      assert.deepEqual(p3.json.plan.upgrades, [
        { deployment_id: 'd1', ecosystem: 'wren', package: 'app', version: '2.0.0' },
        { deployment_id: 'd1', ecosystem: 'wren', package: 'lib', version: '2.0.0' },
      ]);
    } finally {
      await srv.close();
    }
  });

  it('handles Stage-3 takeover boundary late scan on day === H with known=H vs known=H+5', async () => {
    const s3Dir = createTempDir('s3-boundary-');
    const s3Port = await findFreePort();
    const s3Url = `http://127.0.0.1:${s3Port}`;
    const s3Proc = spawnServerProcess(STAGE3_ENTRY, { port: s3Port, dataDir: s3Dir });
    const s4Srv = await startServer();

    try {
      await waitForHealth(s3Url);
      await resetDefault(s3Url);

      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r1',
        body: { package: 'pkg', version: '1.0.0', day: 5 },
      });
      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r2',
        body: { package: 'pkg', version: '2.0.0', day: 5 },
      });
      await request(s3Url, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc5',
        body: { day: 5, packages: [{ package: 'pkg', version: '1.0.0' }] },
      });
      await request(s3Url, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a5',
        body: {
          advisory_id: 'A-B',
          package: 'pkg',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 80,
          likelihood: 100,
          day: 5,
        },
      });
      await request(s3Url, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r20',
        body: { package: 'pkg', version: '2.1.0', day: 20 },
      });

      const doc = await request(s3Url, 'GET', '/_test/export');
      assert.equal(doc.status, 200);
      assert.equal((await request(s4Srv.baseUrl, 'POST', '/_test/import', { body: doc.json })).status, 204);

      // Advance clock to 25
      await request(s4Srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r25',
        body: { package: 'pkg', version: '2.2.0', day: 25 },
      });

      // Late scan on day === H (20) is ALLOWED (20 >= max(0, 25-14, min_scan_day=20)) and closes A-B!
      const sc20 = await request(s4Srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's4-late-20',
        body: { day: 20, packages: [{ package: 'pkg', version: '2.0.0' }] },
      });
      assert.equal(sc20.status, 200);

      // Current (day 25) and as_of=20 (known now) -> closed!
      assert.equal((await request(s4Srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops })).json.exposures.length, 0);
      assert.equal((await request(s4Srv.baseUrl, 'GET', '/exposures?as_of=20', { token: TOKENS.ops })).json.exposures.length, 0);

      // as_of=20&known=20 (before day 25 milestone!) -> STILL open with opened_day = 5!
      const k20 = await request(srvUrl(s4Srv), 'GET', '/exposures?as_of=20&known=20', { token: TOKENS.ops });
      assert.equal(k20.status, 200);
      assert.equal(k20.json.exposures.length, 1);
      assert.equal(k20.json.exposures[0].opened_day, 5);
    } finally {
      s3Proc.kill('SIGKILL');
      await new Promise((resolve) => s3Proc.once('exit', resolve));
      await s4Srv.close();
      fs.rmSync(s3Dir, { recursive: true, force: true });
    }
  });
});

function srvUrl(srv) {
  return srv.baseUrl;
}
