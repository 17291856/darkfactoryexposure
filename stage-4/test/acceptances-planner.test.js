import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { TOKENS, request, resetDefault, startServer } from './helpers.js';

describe('Stage 4 Parts 6 & 7: Accepted Risk, Planner Integration, and Upgrades That Fail', () => {
  it('handles POST /acceptances auth/validation/overlaps, zero weight & overdue=false, and expiration', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);

      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r1',
        body: { package: 'pkg-a', version: '1.0.0', day: 1 },
      });
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r2',
        body: { package: 'pkg-a', version: '2.0.0', day: 1 },
      });
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 's1',
        body: { day: 1, packages: [{ package: 'pkg-a', version: '1.0.0' }] },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'a1',
        body: {
          advisory_id: 'A1',
          package: 'pkg-a',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 95, // 7d SLA -> fix_by = 8
          likelihood: 400,
          day: 1,
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories/A1/exploited', {
        token: TOKENS.feed,
        idemKey: 'exp1',
        body: { day: 10 },
      });

      // On day 10 (before acceptance): overdue=true (10 > 8), exploited=true
      let sum = await request(srv.baseUrl, 'GET', '/summary', { token: TOKENS.ops });
      assert.equal(sum.json.open_exposures, 1);
      assert.equal(sum.json.overdue, 1);
      assert.equal(sum.json.exploited_open, 1);
      assert.equal(sum.json.risk, 4 * 95 * 10 * 5);

      // Auth & validation checks on POST /acceptances
      const feedForbid = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.feed,
        idemKey: 'acc-forbid',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 10 },
      });
      assert.equal(feedForbid.status, 403);

      const badUntil = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'acc-bad-until',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 9, day: 10 },
      });
      assert.equal(badUntil.status, 422);

      // team-2 cannot accept d1 (owned by team-1) -> 404 not_found
      const otherTeam = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t2,
        idemKey: 'acc-other-team',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 10 },
      });
      assert.equal(otherTeam.status, 404);
      assert.equal(otherTeam.json.error.code, 'not_found');

      // Unknown advisory or unexposed deployment -> 409 not_exposed
      const unknownAdv = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'acc-no-adv',
        body: { deployment_id: 'd1', advisory_id: 'NOPE', until: 20, day: 10 },
      });
      assert.equal(unknownAdv.status, 409);
      assert.equal(unknownAdv.json.error.code, 'not_exposed');

      const unexposedDep = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.ops,
        idemKey: 'acc-unexp',
        body: { deployment_id: 'd2', advisory_id: 'A1', until: 20, day: 10 },
      });
      assert.equal(unexposedDep.status, 409);
      assert.equal(unexposedDep.json.error.code, 'not_exposed');

      // team-1 accepts (d1, A1) on day 10 until 15
      const acc1 = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'acc-1',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 15, day: 10 },
      });
      assert.equal(acc1.status, 201);
      assert.deepEqual(acc1.json.acceptance, {
        deployment_id: 'd1',
        advisory_id: 'A1',
        from: 10,
        until: 15,
      });

      // ops adds overlapping acceptance until 25 on day 10 -> accepted_until becomes max = 25!
      const acc2 = await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.ops,
        idemKey: 'acc-2',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 25, day: 10 },
      });
      assert.equal(acc2.status, 201);

      // Check exposure on day 10: accepted_until=25, overdue=false, exploited=true
      const exps10 = await request(srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(exps10.json.exposures[0].accepted_until, 25);
      assert.equal(exps10.json.exposures[0].overdue, false);
      assert.equal(exps10.json.exposures[0].exploited, true);

      // Summary on day 10: open_exposures=1, exploited_open=1, overdue=0, risk=0!
      sum = await request(srv.baseUrl, 'GET', '/summary', { token: TOKENS.ops });
      assert.equal(sum.json.open_exposures, 1);
      assert.equal(sum.json.exploited_open, 1);
      assert.equal(sum.json.overdue, 0);
      assert.equal(sum.json.risk, 0);

      // Advance clock to day 26 (past until=25) -> acceptance expired!
      await request(srv.baseUrl, 'POST', '/releases', {
        token: TOKENS.feed,
        idemKey: 'r-26',
        body: { package: 'pkg-a', version: '3.0.0', day: 26 },
      });

      const exps26 = await request(srv.baseUrl, 'GET', '/exposures', { token: TOKENS.ops });
      assert.equal(exps26.json.exposures[0].accepted_until, null);
      assert.equal(exps26.json.exposures[0].overdue, true);

      const sum26 = await request(srv.baseUrl, 'GET', '/summary', { token: TOKENS.ops });
      assert.equal(sum26.json.overdue, 1);
      assert.equal(sum26.json.risk, 4 * 95 * 10 * 5);

      // Historical as_of=20: was accepted (until=25) -> risk=0, overdue=0!
      const sum20 = await request(srv.baseUrl, 'GET', '/summary?as_of=20', { token: TOKENS.ops });
      assert.equal(sum20.json.overdue, 0);
      assert.equal(sum20.json.risk, 0);
    } finally {
      await srv.close();
    }
  });

  it('excludes accepted-on-plan-day exposures from Rule 4 saturation, skips withdrawn advisories, and re-plans failed upgrades', async () => {
    const srv = await startServer();
    try {
      await resetDefault(srv.baseUrl);

      for (const [pkg, ver] of [
        ['pkg-a', '1.0.0'],
        ['pkg-a', '2.0.0'],
        ['pkg-b', '1.0.0'],
        ['pkg-b', '2.0.0'],
      ]) {
        await request(srv.baseUrl, 'POST', '/releases', {
          token: TOKENS.feed,
          idemKey: `rel-${pkg}-${ver}`,
          body: { package: pkg, version: ver, day: 1 },
        });
      }

      // d1 runs pkg-a@1.0.0, d2 runs pkg-b@1.0.0
      await request(srv.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc-d1',
        body: { day: 1, packages: [{ package: 'pkg-a', version: '1.0.0' }] },
      });
      await request(srv.baseUrl, 'POST', '/deployments/d2/scans', {
        token: TOKENS.scanner,
        idemKey: 'sc-d2',
        body: { day: 1, packages: [{ package: 'pkg-b', version: '1.0.0' }] },
      });

      // A1 affects pkg-a@1.0.0 (severity 95), A2 affects pkg-b@1.0.0 (severity 50)
      // A-WD affects pkg-b@2.0.0 (severity 100) — then WITHDRAWN!
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'adv-a1',
        body: {
          advisory_id: 'A1',
          package: 'pkg-a',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 95,
          likelihood: 500,
          day: 1,
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'adv-a2',
        body: {
          advisory_id: 'A2',
          package: 'pkg-b',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 50,
          likelihood: 100,
          day: 1,
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: 'adv-wd',
        body: {
          advisory_id: 'A-WD',
          package: 'pkg-b',
          ranges: [{ introduced: '2.0.0', fixed: null }],
          severity: 100,
          likelihood: 1000,
          day: 1,
        },
      });
      await request(srv.baseUrl, 'POST', '/advisories/A-WD/withdrawal', {
        token: TOKENS.feed,
        idemKey: 'wd-awd',
        body: { day: 2 },
      });

      // Accept (d1, A1) on day 2 until day 40!
      await request(srv.baseUrl, 'POST', '/acceptances', {
        token: TOKENS.t1,
        idemKey: 'acc-d1-a1',
        body: { deployment_id: 'd1', advisory_id: 'A1', until: 40, day: 2 },
      });

      // Plan on day 2 with 5 slots:
      // - (d1, A1) is accepted through day 40 -> MUST NOT be scheduled even with spare slots!
      // - (d2, A2) is unaccepted -> MUST be upgraded to 2.0.0 (withdrawn A-WD must NOT penalize 2.0.0)!
      const p2 = await request(srv.baseUrl, 'POST', '/plans', {
        token: TOKENS.ops,
        idemKey: 'plan-2',
        body: { day: 2, slots: 5 },
      });
      assert.equal(p2.status, 201);
      assert.deepEqual(p2.json.plan.upgrades, [
        { deployment_id: 'd2', ecosystem: 'plain', package: 'pkg-b', version: '2.0.0' },
      ]);

      // Part 7 (Upgrades that fail): team-2 fails to carry out day-2 upgrade -> no scan arrives!
      // Verify d2 still runs 1.0.0 and day-3 plan re-plans d2's pkg-b upgrade!
      const dep2 = await request(srv.baseUrl, 'GET', '/deployments/d2', { token: TOKENS.ops });
      assert.equal(dep2.json.deployment.packages[0].version, '1.0.0');

      const p3 = await request(srv.baseUrl, 'POST', '/plans', {
        token: TOKENS.ops,
        idemKey: 'plan-3',
        body: { day: 3, slots: 5 },
      });
      assert.equal(p3.status, 201);
      assert.deepEqual(p3.json.plan.upgrades, [
        { deployment_id: 'd2', ecosystem: 'plain', package: 'pkg-b', version: '2.0.0' },
      ]);
    } finally {
      await srv.close();
    }
  });
});
