import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { TOKENS, request, resetDefault, startServer } from './helpers.js';

describe('Stage 4 Parts 3, 4 & 5: Moment Timeline, Late Scans, and known Queries', () => {
  it('enforces 14-day late scan window, moves opened_day backward & splits interval forward, preserves last_scan_day', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);

      // Publish releases on day 1
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-bad',
        body: { ecosystem: 'wren', package: 'core', version: '1.0.0', day: 1 },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-good',
        body: { ecosystem: 'wren', package: 'core', version: '2.0.0', day: 1 },
      });
      // Publish advisory on day 1 affecting 1.0.0 (severity 90 -> 7d SLA)
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a1',
        body: {
          advisory_id: 'A1',
          ecosystem: 'wren',
          package: 'core',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 90,
          likelihood: 100,
          day: 1,
        },
      });

      // Scan d1 on day 12 running 1.0.0 -> opened_day = 12, fix_by = 19
      const s12 = await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's-d1-12',
        body: { day: 12, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
      });
      assert.equal(s12.status, 200);
      assert.equal(s12.json.deployment.last_scan_day, 12);

      // Advance highest_day to 20 via release
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-20',
        body: { ecosystem: 'wren', package: 'core', version: '2.1.0', day: 20 },
      });

      // Late scan on day 5 (20 - 5 = 15 > 14) -> 409 stale_time!
      const tooLate = await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's-too-late',
        body: { day: 5, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
      });
      assert.equal(tooLate.status, 409);
      assert.equal(tooLate.json.error.code, 'stale_time');

      // Late scan on day 6 (20 - 6 = 14 -> ALLOWED!) running 1.0.0:
      // Moves d1's opened_day BACKWARD from 12 to 6!
      // And response MUST still report d1's post-acceptance last_scan_day=12 (highest scan day)!
      const late6 = await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's-late-6',
        body: { day: 6, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
      });
      assert.equal(late6.status, 200);
      assert.equal(late6.json.deployment.last_scan_day, 12);

      let exps = await request(srv.baseUrl, 'GET', '/exposures?deployment_id=d1', { token: TOKENS.ops });
      assert.equal(exps.json.exposures.length, 1);
      assert.equal(exps.json.exposures[0].opened_day, 6);
      assert.equal(exps.json.exposures[0].fix_by, 13);
      assert.equal(exps.json.exposures[0].overdue, true); // 20 > 13

      // Check known=15 (before highest_day rose to 20): late scan at day 20 NOT yet known -> opened_day=12!
      const expK15 = await request(srv.baseUrl, 'GET', '/exposures?as_of=15&known=15&deployment_id=d1', {
        token: TOKENS.ops,
      });
      assert.equal(expK15.status, 200);
      assert.equal(expK15.json.exposures.length, 1);
      assert.equal(expK15.json.exposures[0].opened_day, 12);
      assert.equal(expK15.json.exposures[0].fix_by, 19);
      assert.equal(expK15.json.exposures[0].overdue, false);

      // Check as_of=15 (known now, day 20): late scan IS known -> opened_day=6, fix_by=13, overdue=true!
      const expNow15 = await request(srv.baseUrl, 'GET', '/exposures?as_of=15&deployment_id=d1', {
        token: TOKENS.ops,
      });
      assert.equal(expNow15.json.exposures[0].opened_day, 6);
      assert.equal(expNow15.json.exposures[0].fix_by, 13);
      assert.equal(expNow15.json.exposures[0].overdue, true);

      // Now split the interval! Late scan on day 9 running SAFE 2.0.0:
      // Timeline for d1: day 6 (1.0.0 -> opens 6), day 9 (2.0.0 -> closes!), day 12 (1.0.0 -> RE-OPENS 12)!
      const split9 = await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's-split-9',
        body: { day: 9, packages: [{ ecosystem: 'wren', package: 'core', version: '2.0.0' }] },
      });
      assert.equal(split9.status, 200);
      assert.equal(split9.json.deployment.last_scan_day, 12);
      assert.equal(split9.json.deployment.packages[0].version, '1.0.0'); // day 12 scan is still latest!

      // Current exposure on d1 now has opened_day=12 (moved FORWARD!) and fix_by=19
      exps = await request(srv.baseUrl, 'GET', '/exposures?deployment_id=d1', { token: TOKENS.ops });
      assert.equal(exps.json.exposures[0].opened_day, 12);
      assert.equal(exps.json.exposures[0].fix_by, 19);

      // as_of=10 shows NO exposure (was running 2.0.0 between day 9 and day 12)!
      const expDay10 = await request(srv.baseUrl, 'GET', '/exposures?as_of=10&deployment_id=d1', {
        token: TOKENS.ops,
      });
      assert.equal(expDay10.json.exposures.length, 0);

      // GET /deployments/d1?as_of=10 shows 2.0.0 and last_scan_day=9!
      const depDay10 = await request(srv.baseUrl, 'GET', '/deployments/d1?as_of=10', {
        token: TOKENS.ops,
      });
      assert.equal(depDay10.status, 200);
      assert.equal(depDay10.json.deployment.last_scan_day, 9);
      assert.equal(depDay10.json.deployment.packages[0].version, '2.0.0');
    } finally {
      await srv.close();
    }
  });

  it('handles same-day moment ordering (scan -> advisory -> scan) and known query validation/check order', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);

      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r1',
        body: { ecosystem: 'wren', package: 'app', version: '1.0.0', day: 5, requires: [{ package: 'lib', range: { introduced: '1.0.0', fixed: null } }] },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r2',
        body: { ecosystem: 'wren', package: 'lib', version: '1.0.0', day: 5 },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r3',
        body: { ecosystem: 'wren', package: 'lib', version: '2.0.0', day: 5 },
      });

      // Same day 5: scan1 (lib@1.0.0) -> publish A1 -> scan2 (lib@2.0.0)
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sd-1',
        body: {
          day: 5,
          packages: [
            { ecosystem: 'wren', package: 'app', version: '1.0.0' },
            { ecosystem: 'wren', package: 'lib', version: '1.0.0' },
          ],
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'sd-adv',
        body: {
          advisory_id: 'A-SAME',
          ecosystem: 'wren',
          package: 'lib',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 75,
          likelihood: 100,
          day: 5,
        },
      });
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sd-2',
        body: {
          day: 5,
          packages: [
            { ecosystem: 'wren', package: 'app', version: '1.0.0' },
            { ecosystem: 'wren', package: 'lib', version: '2.0.0' },
          ],
        },
      });

      // End of day 5: closed by scan2!
      const exps5 = await request(srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(exps5.json.exposures.length, 0);

      // Check query validation for `known`:
      // 1. known without as_of -> 422 on /exposures and /summary
      const kNoAsOfExp = await request(srv.baseUrl, 'GET', '/exposures?known=5', { token: TOKENS.ops });
      assert.equal(kNoAsOfExp.status, 422);
      const kNoAsOfSum = await request(srv.baseUrl, 'GET', '/summary?known=5', { token: TOKENS.ops });
      assert.equal(kNoAsOfSum.status, 422);

      // 2. GET /deployments/d1?as_of=5&known=5 -> 422 (known not supported on /deployments/{id})
      const depKnown = await request(srv.baseUrl, 'GET', '/deployments/d1?as_of=5&known=5', {
        token: TOKENS.ops,
      });
      assert.equal(depKnown.status, 422);

      // 3. known < as_of -> 422; known > highest_day -> 422; leading zero -> 422
      assert.equal(
        (await request(srv.baseUrl, 'GET', '/exposures?as_of=5&known=4', { token: TOKENS.ops })).status,
        422
      );
      assert.equal(
        (await request(srv.baseUrl, 'GET', '/exposures?as_of=5&known=6', { token: TOKENS.ops })).status,
        422
      );
      assert.equal(
        (await request(srv.baseUrl, 'GET', '/exposures?as_of=5&known=05', { token: TOKENS.ops })).status,
        422
      );

      // 4. Exact check order on GET /exposures: known (422) BEFORE deployment_id (404)!
      const orderCheck = await request(
        srv.baseUrl,
        'GET',
        '/exposures?as_of=5&known=4&deployment_id=does-not-exist',
        { token: TOKENS.ops }
      );
      assert.equal(orderCheck.status, 422);
      assert.equal(orderCheck.json.error.code, 'validation_failed');
    } finally {
      await srv.close();
    }
  });
});
