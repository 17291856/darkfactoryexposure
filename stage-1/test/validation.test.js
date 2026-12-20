import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalJson,
  cmpStr,
  compareVersionStr,
  compileRange,
  parseVersion,
  slaDaysForSeverity,
  validateId,
  validatePackageName,
  validateRanges,
  validateResetBody,
  validateTokenRotationBody,
  validateVersion,
  validateWindows,
  versionInRanges,
} from '../src/validation.js';

test('version parsing and numeric componentwise comparison', () => {
  assert.deepEqual(parseVersion('0.0.0'), [0, 0, 0]);
  assert.deepEqual(parseVersion('1.10.0'), [1, 10, 0]);
  assert.deepEqual(parseVersion('999999999.0.123456789'), [999999999, 0, 123456789]);
  assert.equal(compareVersionStr('1.10.0', '1.9.0'), 1);
  assert.equal(compareVersionStr('1.9.0', '1.10.0'), -1);
  assert.equal(compareVersionStr('2.0.0', '1.999.999'), 1);
  assert.equal(compareVersionStr('1.2.3', '1.2.3'), 0);

  const invalid = [
    '',
    '1.0',
    '1.0.0.0',
    '01.0.0',
    '1.02.0',
    '1.2.00',
    'v1.2.3',
    '1.2.3-alpha',
    '1000000000.0.0',
    '-1.0.0',
    '1. 2.3',
    123,
    null,
  ];
  for (const v of invalid) {
    assert.throws(() => validateVersion(v), { status: 422, code: 'validation_failed' });
  }
});

test('range compilation and half-open membership [introduced, fixed)', () => {
  const r1 = compileRange({ introduced: '1.0.0', fixed: '1.2.0' });
  assert.equal(versionInRanges(parseVersion('0.9.9'), [r1]), false);
  assert.equal(versionInRanges(parseVersion('1.0.0'), [r1]), true);
  assert.equal(versionInRanges(parseVersion('1.1.9'), [r1]), true);
  assert.equal(versionInRanges(parseVersion('1.2.0'), [r1]), false);

  const rOpenLow = compileRange({ introduced: null, fixed: '2.0.0' });
  assert.equal(versionInRanges(parseVersion('0.0.0'), [rOpenLow]), true);
  assert.equal(versionInRanges(parseVersion('2.0.0'), [rOpenLow]), false);

  const rOpenHigh = compileRange({ introduced: '2.0.0', fixed: null });
  assert.equal(versionInRanges(parseVersion('1.9.9'), [rOpenHigh]), false);
  assert.equal(versionInRanges(parseVersion('2.0.0'), [rOpenHigh]), true);

  const rAll = compileRange({ introduced: null, fixed: null });
  assert.equal(versionInRanges(parseVersion('0.0.0'), [rAll]), true);

  assert.throws(
    () => compileRange({ introduced: '1.2.0', fixed: '1.2.0' }),
    { status: 422, code: 'validation_failed' }
  );
  assert.throws(
    () => compileRange({ introduced: '1.3.0', fixed: '1.2.0' }),
    { status: 422, code: 'validation_failed' }
  );
  assert.throws(
    () => compileRange({ introduced: '1.0.0', fixed: '1.2.0', extra: 1 }),
    { status: 422, code: 'validation_failed' }
  );
  assert.throws(
    () => validateRanges([]),
    { status: 422, code: 'validation_failed' }
  );
  assert.throws(
    () => validateRanges(Array.from({ length: 11 }, () => ({ introduced: null, fixed: null }))),
    { status: 422, code: 'validation_failed' }
  );
});

test('package name, ID regexes, SLA tiers, windows, and string sort', () => {
  assert.equal(validatePackageName('libz'), 'libz');
  assert.equal(validatePackageName('0pkg-a-9'), '0pkg-a-9');
  assert.throws(() => validatePackageName('-bad'), { status: 422 });
  assert.throws(() => validatePackageName('Upper'), { status: 422 });
  assert.throws(() => validatePackageName('a'.repeat(65)), { status: 422 });

  assert.equal(validateId('A1_b.c:d-9', 'id'), 'A1_b.c:d-9');
  assert.throws(() => validateId('', 'id'), { status: 422 });
  assert.throws(() => validateId('bad/id', 'id'), { status: 422 });
  assert.throws(() => validateId('a'.repeat(65), 'id'), { status: 422 });

  assert.equal(slaDaysForSeverity(100), 7);
  assert.equal(slaDaysForSeverity(90), 7);
  assert.equal(slaDaysForSeverity(89), 30);
  assert.equal(slaDaysForSeverity(70), 30);
  assert.equal(slaDaysForSeverity(69), 90);
  assert.equal(slaDaysForSeverity(40), 90);
  assert.equal(slaDaysForSeverity(39), 180);
  assert.equal(slaDaysForSeverity(0), 180);

  assert.deepEqual(validateWindows([5, 0, 3]), [0, 3, 5]);
  assert.throws(() => validateWindows([]), { status: 422 });
  assert.throws(() => validateWindows([0, 0]), { status: 422 });
  assert.throws(() => validateWindows([7]), { status: 422 });
  assert.throws(() => validateWindows([-1]), { status: 422 });

  // ASCII/UTF-16 char-by-char ordering ('Z' < 'a', 'd10' < 'd2')
  assert.equal(cmpStr('Z', 'a'), -1);
  assert.equal(cmpStr('d10', 'd2'), -1);

  assert.equal(
    canonicalJson({ b: 1, a: [{ y: 2, x: 1 }] }),
    canonicalJson({ a: [{ x: 1, y: 2 }], b: 1 })
  );
});

test('POST /tokens body schema requires exact one of role (feed|scanner) or team_id', () => {
  assert.deepEqual(
    validateTokenRotationBody({ role: 'feed', token: 'new-f', day: 5 }),
    { kind: 'role', role: 'feed', token: 'new-f', day: 5 }
  );
  assert.deepEqual(
    validateTokenRotationBody({ team_id: 't1', token: 'new-t1', day: 5 }),
    { kind: 'team', team_id: 't1', token: 'new-t1', day: 5 }
  );
  assert.throws(
    () => validateTokenRotationBody({ role: 'ops', token: 'x', day: 1 }),
    { status: 422 }
  );
  assert.throws(
    () => validateTokenRotationBody({ role: 'feed', team_id: 't1', token: 'x', day: 1 }),
    { status: 422 }
  );
  assert.throws(
    () => validateTokenRotationBody({ token: 'x', day: 1 }),
    { status: 422 }
  );
});

test('POST /_test/reset rejects duplicate tokens and unknown team refs', () => {
  assert.throws(
    () =>
      validateResetBody({
        teams: [{ team_id: 't1', token: 'dup' }],
        deployments: [],
        feed_token: 'dup',
        scanner_token: 's',
        ops_token: 'o',
      }),
    { status: 422 }
  );
  assert.throws(
    () =>
      validateResetBody({
        teams: [{ team_id: 't1', token: 'tok-t1' }],
        deployments: [{ deployment_id: 'd1', team_id: 't2', criticality: 3, windows: [0] }],
        feed_token: 'f',
        scanner_token: 's',
        ops_token: 'o',
      }),
    { status: 422 }
  );
});
