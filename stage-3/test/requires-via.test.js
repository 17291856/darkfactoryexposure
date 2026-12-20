import test from 'node:test';
import assert from 'node:assert/strict';
import { TOKENS, resetBasic, startTestServer } from './helpers.js';

test('Part 1: POST /releases requires validation, preservation & defaults', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv);

    // 1. Omitted requires defaults to [] in response
    let r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-1',
      body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 },
    });
    assert.equal(r.status, 201);
    assert.deepEqual(r.json, {
      release: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1, requires: [] },
    });

    // 2. Requires naming a package that has NOT been released yet + preserving order and exact version text
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-2',
      body: {
        ecosystem: 'wren',
        package: 'app',
        version: '2.0.0',
        day: 1,
        requires: [
          { package: 'unreleased-dep', range: { introduced: '1.0.0', fixed: null } },
          { package: 'libz', range: { introduced: null, fixed: '2.0.0+build1' } },
        ],
      },
    });
    assert.equal(r.status, 201);
    assert.deepEqual(r.json.release.requires, [
      { package: 'unreleased-dep', range: { introduced: '1.0.0', fixed: null } },
      { package: 'libz', range: { introduced: null, fixed: '2.0.0+build1' } },
    ]);

    // 3. Exactly 10 requires succeeds; 11 fails 422
    const tenReqs = Array.from({ length: 10 }, (_, i) => ({
      package: `dep-${i}`,
      range: { introduced: '1.0.0', fixed: '2.0.0' },
    }));
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-10',
      body: { ecosystem: 'wren', package: 'hub', version: '1.0.0', day: 1, requires: tenReqs },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.release.requires.length, 10);

    const elevenReqs = [...tenReqs, { package: 'dep-10', range: { introduced: '1.0.0', fixed: '2.0.0' } }];
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-11',
      body: { ecosystem: 'wren', package: 'hub', version: '1.1.0', day: 1, requires: elevenReqs },
    });
    assert.equal(r.status, 422);
    assert.equal(r.json.error.code, 'validation_failed');

    // 4. Self-requirement rejected 422
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-self',
      body: {
        ecosystem: 'wren',
        package: 'selfpkg',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'selfpkg', range: { introduced: '1.0.0', fixed: null } }],
      },
    });
    assert.equal(r.status, 422);

    // 5. Duplicate required package rejected 422
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-dup',
      body: {
        ecosystem: 'wren',
        package: 'duppkg',
        version: '1.0.0',
        day: 1,
        requires: [
          { package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } },
          { package: 'libz', range: { introduced: '2.0.0', fixed: '3.0.0' } },
        ],
      },
    });
    assert.equal(r.status, 422);

    // 6. Extra ecosystem key inside requires item rejected 422
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-extra-key',
      body: {
        ecosystem: 'wren',
        package: 'extrapkg',
        version: '1.0.0',
        day: 1,
        requires: [{ ecosystem: 'wren', package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
      },
    });
    assert.equal(r.status, 422);

    // 7. Range validated in release's ecosystem: heron range fails on plain, introduced >= fixed fails
    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-bad-eco-range',
      body: {
        ecosystem: 'plain',
        package: 'p1',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'p2', range: { introduced: '1!1.0.0', fixed: null } }],
      },
    });
    assert.equal(r.status, 422);

    r = await srv.req('POST', '/releases', {
      token: TOKENS.feed,
      idemKey: 'rel-bad-order-range',
      body: {
        ecosystem: 'wren',
        package: 'p1',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'p2', range: { introduced: '1.0.0+a', fixed: '1.0.0+b' } }],
      },
    });
    assert.equal(r.status, 422); // equal by wren version order -> introduced < fixed fails!
  } finally {
    await srv.close();
  }
});

test('Part 1: Exposure via reachability — diamond DAG, cycles, unsatisfied range edges, ecosystem isolation', async () => {
  const srv = await startTestServer();
  try {
    await resetBasic(srv);

    const postRel = (key, body) =>
      srv.req('POST', '/releases', { token: TOKENS.feed, idemKey: key, body });

    // Diamond + chain in wren:
    // api -> mid-a -> libz (with UNSATISFIED range on libz — must still count for `via`!)
    // worker -> mid-b -> libz
    // standalone (top-level self)
    // Pure cycle: cyc-a <-> cyc-b (no top-level -> via: [])
    // Top-level into cycle: entry -> ring1 -> ring2 -> ring1 (via: ["entry"])
    // Same-name package in heron: heron/api -> heron/libz (must NOT bleed into wren/libz!)
    assert.equal((await postRel('r1', { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 1 })).status, 201);
    assert.equal(
      (
        await postRel('r2', {
          ecosystem: 'wren',
          package: 'mid-a',
          version: '1.0.0',
          day: 1,
          // Unsatisfied range [2.0.0, null), but still lists libz -> edge MUST exist for `via`!
          requires: [{ package: 'libz', range: { introduced: '2.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r3', {
          ecosystem: 'wren',
          package: 'mid-b',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r4', {
          ecosystem: 'wren',
          package: 'z-worker',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'mid-b', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r5', {
          ecosystem: 'wren',
          package: 'a-api',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'mid-a', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal((await postRel('r6', { ecosystem: 'wren', package: 'solo', version: '1.0.0', day: 1 })).status, 201);

    // Pure cycle
    assert.equal(
      (
        await postRel('r7', {
          ecosystem: 'wren',
          package: 'cyc-a',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'cyc-b', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r8', {
          ecosystem: 'wren',
          package: 'cyc-b',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'cyc-a', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );

    // Top-level into cycle
    assert.equal(
      (
        await postRel('r9', {
          ecosystem: 'wren',
          package: 'entry',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'ring-1', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r10', {
          ecosystem: 'wren',
          package: 'ring-1',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'ring-2', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );
    assert.equal(
      (
        await postRel('r11', {
          ecosystem: 'wren',
          package: 'ring-2',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'ring-1', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );

    // Heron ecosystem with same names
    assert.equal((await postRel('r12', { ecosystem: 'heron', package: 'libz', version: '1.0.0', day: 1 })).status, 201);
    assert.equal(
      (
        await postRel('r13', {
          ecosystem: 'heron',
          package: 'heron-top',
          version: '1.0.0',
          day: 1,
          requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: null } }],
        })
      ).status,
      201
    );

    // Scan d1 with all packages
    const scanRes = await srv.req('POST', '/deployments/d1/scans', {
      token: TOKENS.scanner,
      idemKey: 'scan-1',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
          { ecosystem: 'wren', package: 'mid-a', version: '1.0.0' },
          { ecosystem: 'wren', package: 'mid-b', version: '1.0.0' },
          { ecosystem: 'wren', package: 'z-worker', version: '1.0.0' },
          { ecosystem: 'wren', package: 'a-api', version: '1.0.0' },
          { ecosystem: 'wren', package: 'solo', version: '1.0.0' },
          { ecosystem: 'wren', package: 'cyc-a', version: '1.0.0' },
          { ecosystem: 'wren', package: 'cyc-b', version: '1.0.0' },
          { ecosystem: 'wren', package: 'entry', version: '1.0.0' },
          { ecosystem: 'wren', package: 'ring-1', version: '1.0.0' },
          { ecosystem: 'wren', package: 'ring-2', version: '1.0.0' },
          { ecosystem: 'heron', package: 'libz', version: '1.0.0' },
          { ecosystem: 'heron', package: 'heron-top', version: '1.0.0' },
        ],
      },
    });
    assert.equal(scanRes.status, 200);

    // Publish advisories on each target package
    const advTargets = [
      ['ADV-1', 'wren', 'libz'],
      ['ADV-2', 'wren', 'solo'],
      ['ADV-3', 'wren', 'cyc-a'],
      ['ADV-4', 'wren', 'ring-2'],
      ['ADV-5', 'heron', 'libz'],
    ];
    for (const [id, eco, pkg] of advTargets) {
      const ar = await srv.req('POST', '/advisories', {
        token: TOKENS.feed,
        idemKey: `adv-${id}`,
        body: {
          advisory_id: id,
          ecosystem: eco,
          package: pkg,
          ranges: [{ introduced: null, fixed: '2.0.0' }],
          severity: 50,
          likelihood: 100,
          day: 2,
        },
      });
      assert.equal(ar.status, 201);
    }

    const expsRes = await srv.req('GET', '/exposures?deployment_id=d1', { token: TOKENS.ops });
    assert.equal(expsRes.status, 200);
    const byAdv = new Map(expsRes.json.exposures.map((e) => [e.advisory_id, e]));

    assert.deepEqual(byAdv.get('ADV-1').via, ['a-api', 'z-worker']); // sorted asc, unsatisfied range included, heron-top excluded!
    assert.deepEqual(byAdv.get('ADV-2').via, ['solo']); // self top-level
    assert.deepEqual(byAdv.get('ADV-3').via, []); // pure cycle -> empty via!
    assert.deepEqual(byAdv.get('ADV-4').via, ['entry']); // top-level reaching cycle!
    assert.deepEqual(byAdv.get('ADV-5').via, ['heron-top']); // isolated to heron!
  } finally {
    await srv.close();
  }
});
