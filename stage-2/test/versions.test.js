import test from 'node:test';
import assert from 'node:assert/strict';
import {
  compareParsedVersions,
  compareVersionStr,
  parseEcosystemVersion,
  versionInRanges,
} from '../src/versions.js';
import { compileRange, validateRanges } from '../src/validation.js';

function assertOrdered(ecosystem, ascendingList) {
  const parsed = ascendingList.map((v) => {
    const p = parseEcosystemVersion(ecosystem, v);
    assert.ok(p, `Expected valid ${ecosystem} version: ${v}`);
    return { v, p };
  });
  for (let i = 0; i < parsed.length; i++) {
    assert.equal(compareParsedVersions(parsed[i].p, parsed[i].p), 0);
    for (let j = i + 1; j < parsed.length; j++) {
      assert.equal(
        compareParsedVersions(parsed[i].p, parsed[j].p),
        -1,
        `Expected ${ecosystem}: ${parsed[i].v} < ${parsed[j].v}`
      );
      assert.equal(
        compareParsedVersions(parsed[j].p, parsed[i].p),
        1,
        `Expected ${ecosystem}: ${parsed[j].v} > ${parsed[i].v}`
      );
      assert.notEqual(
        parsed[i].p.orderKey,
        parsed[j].p.orderKey,
        `Distinct ordered ${ecosystem} versions must have distinct orderKeys: ${parsed[i].v} vs ${parsed[j].v}`
      );
    }
  }
}

function assertEqualGroup(ecosystem, versions) {
  const parsed = versions.map((v) => {
    const p = parseEcosystemVersion(ecosystem, v);
    assert.ok(p, `Expected valid ${ecosystem} version: ${v}`);
    return { v, p };
  });
  for (let i = 0; i < parsed.length; i++) {
    for (let j = 0; j < parsed.length; j++) {
      assert.equal(
        compareParsedVersions(parsed[i].p, parsed[j].p),
        0,
        `Expected ${ecosystem}: ${parsed[i].v} == ${parsed[j].v}`
      );
      assert.equal(
        parsed[i].p.orderKey,
        parsed[j].p.orderKey,
        `Equal ${ecosystem} versions must share orderKey: ${parsed[i].v} vs ${parsed[j].v}`
      );
    }
  }
}

test('plain versions: syntax, 9-digit limit, and numeric order', () => {
  assertOrdered('plain', ['0.0.0', '0.0.1', '0.1.0', '1.9.0', '1.10.0', '999999999.999999999.999999999']);
  for (const bad of ['', '1.0', '1.0.0.0', '01.0.0', '1.00.0', '1.0.0-rc.1', '1.0.0+b', '1000000000.0.0']) {
    assert.equal(parseEcosystemVersion('plain', bad), null, `Expected invalid plain: ${bad}`);
  }
});

test('wren versions: numeric NEWER than alphanumeric, build ignored, strict validation', () => {
  // CRITICAL SPEC RULE: alphanumeric < numeric (opposite of semver!)
  assertOrdered('wren', [
    '1.0.0-A',
    '1.0.0-Z',
    '1.0.0-a',
    '1.0.0-a.0',
    '1.0.0-a.1',
    '1.0.0-alpha',
    '1.0.0-alpha.beta',
    '1.0.0-alpha.1',
    '1.0.0-beta',
    '1.0.0-rc-1',
    '1.0.0-0',
    '1.0.0-1',
    '1.0.0-2',
    '1.0.0-10',
    '1.0.0-999999999',
    '1.0.0',
    '1.0.1-alpha',
    '1.0.1',
  ]);

  assertEqualGroup('wren', ['1.0.0', '1.0.0+a', '1.0.0+b.01.build-2026010101']);
  assertEqualGroup('wren', ['1.0.0-0a', '1.0.0-0a+xyz']);

  // 0a is alphanumeric, 0 is numeric -> 0a < 0
  assert.equal(compareVersionStr('wren', '1.0.0-0a', '1.0.0-0'), -1);

  // Max length 64 exact boundary
  const len64 = '1.0.0-' + 'a'.repeat(58);
  const len65 = '1.0.0-' + 'a'.repeat(59);
  assert.equal(len64.length, 64);
  assert.ok(parseEcosystemVersion('wren', len64));
  assert.equal(parseEcosystemVersion('wren', len65), null);

  for (const bad of [
    '1.0',
    '01.0.0',
    '1.0.0-',
    '1.0.0+',
    '1.0.0-+a',
    '1.0.0-01',
    '1.0.0-a.01',
    '1.0.0-1000000000',
    '1.0.0-a..b',
    '1.0.0+a..b',
    '1.0.0+a+b',
    '1.0.0-a_b',
  ]) {
    assert.equal(parseEcosystemVersion('wren', bad), null, `Expected invalid wren: ${bad}`);
  }
});

test('heron versions: epoch, 1..5 release padding, suffix ordering, strict validation', () => {
  assertOrdered('heron', [
    '0.1',
    '1.0.dev0',
    '1.0.dev2',
    '1.0.dev10',
    '1.0a0',
    '1.0a2',
    '1.0a10',
    '1.0b0',
    '1.0rc0',
    '1.0rc1',
    '1.0',
    '1.0.post0',
    '1.0.post1',
    '1.0.0.0.1',
    '2.0',
    '1!0.1.dev0',
    '1!0.1',
    '2!0',
  ]);

  assertEqualGroup('heron', ['1', '1.0', '1.0.0', '1.0.0.0', '1.0.0.0.0', '0!1.0', '0!1.0.0.0.0']);
  assertEqualGroup('heron', ['1.0a1', '0!1.0.0a1']);
  assertEqualGroup('heron', ['1.0.post0', '0!1.0.0.0.0.post0']);

  for (const bad of [
    '',
    '1.2.3.4.5.6',
    '01!1.0',
    '1.01',
    '1.0a',
    '1.0b',
    '1.0rc',
    '1.0.post',
    '1.0.dev',
    '1.0a01',
    '1.0a1.dev0',
    '1.0.post1.dev0',
    '1.0RC1',
    '1.0A1',
    '1.0-1',
    '1!2!3.0',
    '1000000000.0',
  ]) {
    assert.equal(parseEcosystemVersion('heron', bad), null, `Expected invalid heron: ${bad}`);
  }
});

test('crane versions: epoch, leading zeros in digit runs, ~ < end < letters < . < +, revision default', () => {
  assertOrdered('crane', [
    '0~',
    '0',
    '1.0~~',
    '1.0~',
    '1.0~a',
    '1.0~rc1',
    '1.0~rc2',
    '1.0-~',
    '1.0-0~1',
    '1.0',
    '1.0-0a',
    '1.0-1',
    '1.0-2',
    '1.0-10',
    '1.0-A',
    '1.0-a',
    '1.0-.',
    '1.0-+',
    '1.0A',
    '1.0Z',
    '1.0a',
    '1.0z',
    '1.0.0',
    '1.0.1',
    '1.0+dfsg1',
    '1.1',
    '1:0~',
    '1:0',
    '2:0.1',
  ]);

  assertEqualGroup('crane', ['1.1', '0:1.1', '1.01', '0:1.01-0', '0:000000001.000000001-000000000']);
  assertEqualGroup('crane', ['1a', '1a0', '0:01a00-00']);
  assertEqualGroup('crane', ['0', '00', '0:000-00']);

  for (const bad of [
    '',
    'a1',
    '~1',
    '01:1.0',
    ':1.0',
    '1:',
    '1.0-',
    '1.0-1-2',
    '1:2:3',
    '1.0000000001',
    '1.0-0000000001',
    '1.0_1',
    '1'.repeat(65),
  ]) {
    assert.equal(parseEcosystemVersion('crane', bad), null, `Expected invalid crane: ${bad}`);
  }
});

test('ranges enforce strict introduced < fixed by version order and half-open membership', () => {
  // Equal-by-order bounds must fail validation
  assert.throws(() => compileRange('wren', { introduced: '1.0.0+a', fixed: '1.0.0+b' }));
  assert.throws(() => compileRange('heron', { introduced: '1.0', fixed: '0!1.0.0' }));
  assert.throws(() => compileRange('crane', { introduced: '1.1', fixed: '0:1.01-0' }));

  // Valid ranges with half-open membership using order equality
  const wrenRanges = validateRanges('wren', [{ introduced: '1.0.0-alpha', fixed: '1.0.0-1' }]);
  assert.equal(versionInRanges(parseEcosystemVersion('wren', '1.0.0-alpha+build1'), wrenRanges), true);
  assert.equal(versionInRanges(parseEcosystemVersion('wren', '1.0.0-beta'), wrenRanges), true);
  assert.equal(versionInRanges(parseEcosystemVersion('wren', '1.0.0-1+build9'), wrenRanges), false);

  const craneRanges = validateRanges('crane', [{ introduced: '1.0~rc1', fixed: '1.0' }]);
  assert.equal(versionInRanges(parseEcosystemVersion('crane', '1.0~rc2'), craneRanges), true);
  assert.equal(versionInRanges(parseEcosystemVersion('crane', '0:1.0-0'), craneRanges), false);
});
