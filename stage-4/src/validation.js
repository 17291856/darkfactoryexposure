import crypto from 'node:crypto';
import {
  ECOSYSTEM_SET,
  cmpStr,
  compareParsedVersions,
  parseEcosystemVersion,
  versionInRange,
  versionInRanges,
} from './versions.js';

export { cmpStr, compareParsedVersions, parseEcosystemVersion, versionInRange, versionInRanges };

export const PACKAGE_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
export const INT_STR_RE = /^(0|[1-9][0-9]*)$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;

export class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function assertExactKeys(obj, requiredKeys, optionalKeys = []) {
  if (!isPlainObject(obj)) {
    throw new HttpError(422, 'validation_failed', 'Expected JSON object');
  }
  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  const keys = Object.keys(obj);
  for (const k of keys) {
    if (!allowed.has(k)) {
      throw new HttpError(422, 'validation_failed', `Unknown field: ${k}`);
    }
  }
  for (const k of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) {
      throw new HttpError(422, 'validation_failed', `Missing required field: ${k}`);
    }
  }
}

export function validateInt(v, min, max, fieldName) {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min || v > max) {
    throw new HttpError(422, 'validation_failed', `Invalid integer for ${fieldName}`);
  }
  return v === 0 ? 0 : v;
}

export function validateDay(v, fieldName = 'day') {
  return validateInt(v, 0, Number.MAX_SAFE_INTEGER, fieldName);
}

export function validateId(v, fieldName) {
  if (typeof v !== 'string' || !ID_RE.test(v)) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function validatePackageName(v, fieldName = 'package') {
  if (typeof v !== 'string' || !PACKAGE_RE.test(v)) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function validateEcosystem(v, fieldName = 'ecosystem') {
  if (typeof v !== 'string' || !ECOSYSTEM_SET.has(v)) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function validateOptionalEcosystem(obj, fieldName = 'ecosystem') {
  if (!Object.prototype.hasOwnProperty.call(obj, 'ecosystem')) {
    return 'plain';
  }
  return validateEcosystem(obj.ecosystem, fieldName);
}

export function validateTokenString(v, fieldName = 'token') {
  if (typeof v !== 'string' || v.length === 0 || v.trim() !== v || /[\r\n\0]/.test(v)) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function validateVersion(ecosystem, v, fieldName = 'version') {
  const parsed = parseEcosystemVersion(ecosystem, v);
  if (!parsed) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName} for ecosystem ${ecosystem}`);
  }
  return { version: v, parsed };
}

export function compileRange(ecosystem, raw) {
  assertExactKeys(raw, ['introduced', 'fixed']);
  let intro = null;
  let introParsed = null;
  if (raw.introduced !== null) {
    const res = validateVersion(ecosystem, raw.introduced, 'ranges[].introduced');
    intro = res.version;
    introParsed = res.parsed;
  }
  let fixed = null;
  let fixedParsed = null;
  if (raw.fixed !== null) {
    const res = validateVersion(ecosystem, raw.fixed, 'ranges[].fixed');
    fixed = res.version;
    fixedParsed = res.parsed;
  }
  if (introParsed !== null && fixedParsed !== null && compareParsedVersions(introParsed, fixedParsed) >= 0) {
    throw new HttpError(422, 'validation_failed', 'Range introduced must be strictly less than fixed');
  }
  return {
    introduced: intro,
    fixed,
    introducedParsed: introParsed,
    fixedParsed: fixedParsed,
  };
}

export function validateRanges(ecosystem, ranges) {
  if (!Array.isArray(ranges) || ranges.length < 1 || ranges.length > 10) {
    throw new HttpError(422, 'validation_failed', 'ranges must be an array of length 1..10');
  }
  return ranges.map((r) => compileRange(ecosystem, r));
}

export function validateRequires(ecosystem, ownPackage, rawRequires) {
  if (!Array.isArray(rawRequires) || rawRequires.length > 10) {
    throw new HttpError(422, 'validation_failed', 'requires must be an array of length 0..10');
  }
  const seen = new Set();
  const out = [];
  for (const item of rawRequires) {
    assertExactKeys(item, ['package', 'range']);
    const pkg = validatePackageName(item.package, 'requires[].package');
    if (pkg === ownPackage) {
      throw new HttpError(422, 'validation_failed', `Release cannot require itself: ${pkg}`);
    }
    if (seen.has(pkg)) {
      throw new HttpError(422, 'validation_failed', `Duplicate package in requires: ${pkg}`);
    }
    seen.add(pkg);
    const range = compileRange(ecosystem, item.range);
    out.push({ package: pkg, range });
  }
  return out;
}

export function validateWindows(windows) {
  if (!Array.isArray(windows) || windows.length === 0 || windows.length > 7) {
    throw new HttpError(422, 'validation_failed', 'windows must be a non-empty array of distinct integers 0..6');
  }
  const seen = new Set();
  const out = [];
  for (const w of windows) {
    const val = validateInt(w, 0, 6, 'windows[]');
    if (seen.has(val)) {
      throw new HttpError(422, 'validation_failed', 'windows must contain distinct integers');
    }
    seen.add(val);
    out.push(val);
  }
  out.sort((a, b) => a - b);
  return out;
}

export function slaDaysForSeverity(severity) {
  if (severity >= 90) return 7;
  if (severity >= 70) return 30;
  if (severity >= 40) return 90;
  return 180;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    let out = '[';
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ',';
      out += canonicalJson(value[i]);
    }
    return out + ']';
  }
  const keys = Object.keys(value).sort(cmpStr);
  let out = '{';
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (i > 0) out += ',';
    out += JSON.stringify(k) + ':' + canonicalJson(value[k]);
  }
  return out + '}';
}

export function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

export function hashRequest(pathname, bodyObj) {
  return sha256Hex(pathname + '\0' + canonicalJson(bodyObj));
}

export function validateResetBody(body) {
  assertExactKeys(body, ['teams', 'deployments', 'feed_token', 'scanner_token', 'ops_token']);
  const feed_token = validateTokenString(body.feed_token, 'feed_token');
  const scanner_token = validateTokenString(body.scanner_token, 'scanner_token');
  const ops_token = validateTokenString(body.ops_token, 'ops_token');

  const usedTokens = new Set([feed_token]);
  if (usedTokens.has(scanner_token)) {
    throw new HttpError(422, 'validation_failed', 'Tokens must be unique');
  }
  usedTokens.add(scanner_token);
  if (usedTokens.has(ops_token)) {
    throw new HttpError(422, 'validation_failed', 'Tokens must be unique');
  }
  usedTokens.add(ops_token);

  if (!Array.isArray(body.teams)) {
    throw new HttpError(422, 'validation_failed', 'teams must be an array');
  }
  const teamIds = new Set();
  const teams = [];
  for (const t of body.teams) {
    assertExactKeys(t, ['team_id', 'token']);
    const team_id = validateId(t.team_id, 'team_id');
    const token = validateTokenString(t.token, 'team.token');
    if (teamIds.has(team_id)) {
      throw new HttpError(422, 'validation_failed', `Duplicate team_id: ${team_id}`);
    }
    if (usedTokens.has(token)) {
      throw new HttpError(422, 'validation_failed', 'Tokens must be unique');
    }
    teamIds.add(team_id);
    usedTokens.add(token);
    teams.push({ team_id, token });
  }

  if (!Array.isArray(body.deployments)) {
    throw new HttpError(422, 'validation_failed', 'deployments must be an array');
  }
  const depIds = new Set();
  const deployments = [];
  for (const d of body.deployments) {
    assertExactKeys(d, ['deployment_id', 'team_id', 'criticality', 'windows']);
    const deployment_id = validateId(d.deployment_id, 'deployment_id');
    const team_id = validateId(d.team_id, 'deployment.team_id');
    if (depIds.has(deployment_id)) {
      throw new HttpError(422, 'validation_failed', `Duplicate deployment_id: ${deployment_id}`);
    }
    if (!teamIds.has(team_id)) {
      throw new HttpError(422, 'validation_failed', `Deployment references unknown team_id: ${team_id}`);
    }
    const criticality = validateInt(d.criticality, 1, 5, 'criticality');
    const windows = validateWindows(d.windows);
    depIds.add(deployment_id);
    deployments.push({ deployment_id, team_id, criticality, windows });
  }

  return { feed_token, scanner_token, ops_token, teams, deployments };
}

export function validateReleaseBody(body) {
  assertExactKeys(body, ['package', 'version', 'day'], ['ecosystem', 'requires']);
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  const pkg = validatePackageName(body.package, 'package');
  const { version, parsed } = validateVersion(ecosystem, body.version, 'version');
  const day = validateDay(body.day, 'day');
  const requires = Object.prototype.hasOwnProperty.call(body, 'requires')
    ? validateRequires(ecosystem, pkg, body.requires)
    : [];
  return { ecosystem, pkg, version, parsed, day, requires };
}

export function validateYankBody(body) {
  assertExactKeys(body, ['package', 'version', 'day'], ['ecosystem']);
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  const pkg = validatePackageName(body.package, 'package');
  const { version, parsed } = validateVersion(ecosystem, body.version, 'version');
  const day = validateDay(body.day, 'day');
  return { ecosystem, pkg, version, parsed, day };
}

export function validateFreezeBody(body) {
  assertExactKeys(body, ['deployment_id', 'from', 'until', 'day']);
  const deployment_id = validateId(body.deployment_id, 'deployment_id');
  const day = validateDay(body.day, 'day');
  const from = validateDay(body.from, 'from');
  const until = validateDay(body.until, 'until');
  if (from < day || until < from) {
    throw new HttpError(422, 'validation_failed', 'Freeze requires from >= day and until >= from');
  }
  return { deployment_id, from, until, day };
}

export function validateAdvisoryBody(body) {
  assertExactKeys(body, ['advisory_id', 'package', 'ranges', 'severity', 'likelihood', 'day'], ['ecosystem']);
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  return {
    advisory_id: validateId(body.advisory_id, 'advisory_id'),
    ecosystem,
    pkg: validatePackageName(body.package, 'package'),
    ranges: validateRanges(ecosystem, body.ranges),
    severity: validateInt(body.severity, 0, 100, 'severity'),
    likelihood: validateInt(body.likelihood, 0, 1000, 'likelihood'),
    day: validateDay(body.day, 'day'),
  };
}

export function validateAmendmentBody(body, ecosystem) {
  assertExactKeys(body, ['day'], ['ranges', 'severity']);
  const day = validateDay(body.day, 'day');
  const hasRanges = Object.prototype.hasOwnProperty.call(body, 'ranges');
  const hasSeverity = Object.prototype.hasOwnProperty.call(body, 'severity');
  if (!hasRanges && !hasSeverity) {
    throw new HttpError(422, 'validation_failed', 'At least one of ranges or severity must be provided');
  }
  const out = { day };
  if (hasRanges) {
    out.ranges = validateRanges(ecosystem, body.ranges);
  }
  if (hasSeverity) {
    out.severity = validateInt(body.severity, 0, 100, 'severity');
  }
  return out;
}

export function validateWithdrawalBody(body) {
  assertExactKeys(body, ['day']);
  return { day: validateDay(body.day, 'day') };
}

export function validateExploitedBody(body) {
  assertExactKeys(body, ['day'], ['since']);
  const day = validateDay(body.day, 'day');
  const out = { day };
  if (Object.prototype.hasOwnProperty.call(body, 'since')) {
    const since = validateInt(body.since, 0, day, 'since');
    out.since = since;
  }
  return out;
}

export function validateAcceptanceBody(body) {
  assertExactKeys(body, ['deployment_id', 'advisory_id', 'until', 'day']);
  const deployment_id = validateId(body.deployment_id, 'deployment_id');
  const advisory_id = validateId(body.advisory_id, 'advisory_id');
  const day = validateDay(body.day, 'day');
  const until = validateDay(body.until, 'until');
  if (until < day) {
    throw new HttpError(422, 'validation_failed', 'Acceptance requires until >= day');
  }
  return { deployment_id, advisory_id, until, day };
}

export function validateScanBody(body) {
  assertExactKeys(body, ['day', 'packages']);
  const day = validateDay(body.day, 'day');
  if (!Array.isArray(body.packages)) {
    throw new HttpError(422, 'validation_failed', 'packages must be an array');
  }
  const seen = new Set();
  const packages = [];
  for (const item of body.packages) {
    assertExactKeys(item, ['package', 'version'], ['ecosystem']);
    const ecosystem = validateOptionalEcosystem(item, 'packages[].ecosystem');
    const pkg = validatePackageName(item.package, 'packages[].package');
    const { version, parsed } = validateVersion(ecosystem, item.version, 'packages[].version');
    const key = `${ecosystem}\0${pkg}`;
    if (seen.has(key)) {
      throw new HttpError(422, 'validation_failed', `Duplicate package in scan: ${ecosystem} ${pkg}`);
    }
    seen.add(key);
    packages.push({ ecosystem, package: pkg, version, parsed });
  }
  packages.sort((a, b) => cmpStr(a.ecosystem, b.ecosystem) || cmpStr(a.package, b.package));
  return { day, packages };
}

export function validateDeploymentChangesBody(body) {
  assertExactKeys(body, ['day'], ['criticality', 'windows']);
  const day = validateDay(body.day, 'day');
  const hasCrit = Object.prototype.hasOwnProperty.call(body, 'criticality');
  const hasWin = Object.prototype.hasOwnProperty.call(body, 'windows');
  if (!hasCrit && !hasWin) {
    throw new HttpError(422, 'validation_failed', 'At least one of criticality or windows must be provided');
  }
  const out = { day };
  if (hasCrit) {
    out.criticality = validateInt(body.criticality, 1, 5, 'criticality');
  }
  if (hasWin) {
    out.windows = validateWindows(body.windows);
  }
  return out;
}

export function validateTokenRotationBody(body) {
  assertExactKeys(body, ['token', 'day'], ['role', 'team_id']);
  const hasRole = Object.prototype.hasOwnProperty.call(body, 'role');
  const hasTeam = Object.prototype.hasOwnProperty.call(body, 'team_id');
  if (hasRole === hasTeam) {
    throw new HttpError(422, 'validation_failed', 'Exactly one of role or team_id must be provided');
  }
  const token = validateTokenString(body.token, 'token');
  const day = validateDay(body.day, 'day');
  if (hasRole) {
    if (body.role !== 'feed' && body.role !== 'scanner') {
      throw new HttpError(422, 'validation_failed', 'role must be "feed" or "scanner"');
    }
    return { kind: 'role', role: body.role, token, day };
  }
  const team_id = validateId(body.team_id, 'team_id');
  return { kind: 'team', team_id, token, day };
}

export function validatePlanBody(body) {
  assertExactKeys(body, ['day', 'slots']);
  return {
    day: validateDay(body.day, 'day'),
    slots: validateInt(body.slots, 0, 1000, 'slots'),
  };
}

export function parseAsOfValue(rawAsOf, minAsOfDay, highestDay) {
  if (typeof rawAsOf !== 'string' || !INT_STR_RE.test(rawAsOf)) {
    throw new HttpError(422, 'validation_failed', 'Invalid as_of parameter');
  }
  const parsed = Number(rawAsOf);
  if (!Number.isSafeInteger(parsed) || parsed < minAsOfDay || parsed > highestDay) {
    throw new HttpError(
      422,
      'validation_failed',
      `as_of must be an integer between ${minAsOfDay} and ${highestDay}`
    );
  }
  return parsed === 0 ? 0 : parsed;
}

export function parseKnownValue(rawKnown, asOf, minKnownDay, highestDay) {
  if (asOf === null) {
    throw new HttpError(422, 'validation_failed', 'known requires as_of');
  }
  if (typeof rawKnown !== 'string' || !INT_STR_RE.test(rawKnown)) {
    throw new HttpError(422, 'validation_failed', 'Invalid known parameter');
  }
  const parsed = Number(rawKnown);
  const floor = Math.max(asOf, minKnownDay);
  if (!Number.isSafeInteger(parsed) || parsed < floor || parsed > highestDay) {
    throw new HttpError(
      422,
      'validation_failed',
      `known must be an integer between ${floor} and ${highestDay}`
    );
  }
  return parsed === 0 ? 0 : parsed;
}

export function validateOnlyAsOfQuery(searchParams, minAsOfDay, highestDay) {
  let seenAsOf = false;
  for (const [key] of searchParams.entries()) {
    if (key !== 'as_of') {
      throw new HttpError(422, 'validation_failed', `Unknown query parameter: ${key}`);
    }
    if (seenAsOf) {
      throw new HttpError(422, 'validation_failed', 'Duplicate query parameter: as_of');
    }
    seenAsOf = true;
  }
  if (!seenAsOf) return null;
  return parseAsOfValue(searchParams.get('as_of'), minAsOfDay, highestDay);
}

export function validateSummaryQuery(searchParams, minAsOfDay, minKnownDay, highestDay) {
  const seen = new Set();
  for (const [key] of searchParams.entries()) {
    if (key !== 'as_of' && key !== 'known') {
      throw new HttpError(422, 'validation_failed', `Unknown query parameter: ${key}`);
    }
    if (seen.has(key)) {
      throw new HttpError(422, 'validation_failed', `Duplicate query parameter: ${key}`);
    }
    seen.add(key);
  }

  let as_of = null;
  if (seen.has('as_of')) {
    as_of = parseAsOfValue(searchParams.get('as_of'), minAsOfDay, highestDay);
  }

  let known = null;
  if (seen.has('known')) {
    known = parseKnownValue(searchParams.get('known'), as_of, minKnownDay, highestDay);
  }

  return { as_of, known };
}

export function validateExposuresQuery(searchParams, minAsOfDay, minKnownDay, highestDay) {
  const seen = new Set();
  for (const [key] of searchParams.entries()) {
    if (
      key !== 'deployment_id' &&
      key !== 'ecosystem' &&
      key !== 'limit' &&
      key !== 'after' &&
      key !== 'as_of' &&
      key !== 'known'
    ) {
      throw new HttpError(422, 'validation_failed', `Unknown query parameter: ${key}`);
    }
    if (seen.has(key)) {
      throw new HttpError(422, 'validation_failed', `Duplicate query parameter: ${key}`);
    }
    seen.add(key);
  }

  // Exact check order per Stage 4 spec: limit -> after -> ecosystem -> as_of -> known
  let limit = 100;
  if (seen.has('limit')) {
    const rawLimit = searchParams.get('limit');
    if (!INT_STR_RE.test(rawLimit)) {
      throw new HttpError(422, 'validation_failed', 'Invalid limit');
    }
    const parsed = Number(rawLimit);
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 500) {
      throw new HttpError(422, 'validation_failed', 'limit must be between 1 and 500');
    }
    limit = parsed;
  }

  let after = null;
  if (seen.has('after')) {
    const rawAfter = searchParams.get('after');
    const parts = rawAfter.split('/');
    if (parts.length !== 2 || !ID_RE.test(parts[0]) || !ID_RE.test(parts[1])) {
      throw new HttpError(422, 'validation_failed', 'Invalid after cursor');
    }
    after = { deployment_id: parts[0], advisory_id: parts[1] };
  }

  let ecosystem = null;
  if (seen.has('ecosystem')) {
    ecosystem = validateEcosystem(searchParams.get('ecosystem'), 'ecosystem');
  }

  let as_of = null;
  if (seen.has('as_of')) {
    as_of = parseAsOfValue(searchParams.get('as_of'), minAsOfDay, highestDay);
  }

  let known = null;
  if (seen.has('known')) {
    known = parseKnownValue(searchParams.get('known'), as_of, minKnownDay, highestDay);
  }

  const deployment_id = seen.has('deployment_id') ? searchParams.get('deployment_id') : null;
  return { deployment_id, ecosystem, limit, after, as_of, known };
}
