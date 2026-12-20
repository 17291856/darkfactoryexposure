import crypto from 'node:crypto';

export const PACKAGE_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
export const VERSION_RE = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
export const INT_STR_RE = /^(0|[1-9][0-9]*)$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;

export class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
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

export function validateTokenString(v, fieldName = 'token') {
  if (typeof v !== 'string' || v.length === 0 || v.trim() !== v || /[\r\n\0]/.test(v)) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function parseVersion(v) {
  if (typeof v !== 'string') return null;
  const m = VERSION_RE.exec(v);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function validateVersion(v, fieldName = 'version') {
  const tuple = parseVersion(v);
  if (!tuple) {
    throw new HttpError(422, 'validation_failed', `Invalid ${fieldName}`);
  }
  return v;
}

export function compareTuple(a, b) {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  if (a[2] !== b[2]) return a[2] < b[2] ? -1 : 1;
  return 0;
}

export function compareVersionStr(a, b) {
  const ta = parseVersion(a);
  const tb = parseVersion(b);
  if (!ta || !tb) {
    throw new Error('compareVersionStr called with invalid version');
  }
  return compareTuple(ta, tb);
}

export function compileRange(raw) {
  assertExactKeys(raw, ['introduced', 'fixed']);
  let intro = null;
  let introTuple = null;
  if (raw.introduced !== null) {
    intro = validateVersion(raw.introduced, 'ranges[].introduced');
    introTuple = parseVersion(intro);
  }
  let fixed = null;
  let fixedTuple = null;
  if (raw.fixed !== null) {
    fixed = validateVersion(raw.fixed, 'ranges[].fixed');
    fixedTuple = parseVersion(fixed);
  }
  if (introTuple !== null && fixedTuple !== null && compareTuple(introTuple, fixedTuple) >= 0) {
    throw new HttpError(422, 'validation_failed', 'Range introduced must be strictly less than fixed');
  }
  return {
    introduced: intro,
    fixed,
    introducedTuple: introTuple,
    fixedTuple: fixedTuple,
  };
}

export function validateRanges(ranges) {
  if (!Array.isArray(ranges) || ranges.length < 1 || ranges.length > 10) {
    throw new HttpError(422, 'validation_failed', 'ranges must be an array of length 1..10');
  }
  return ranges.map((r) => compileRange(r));
}

export function versionInRange(verTuple, range) {
  if (range.introducedTuple !== null && compareTuple(verTuple, range.introducedTuple) < 0) {
    return false;
  }
  if (range.fixedTuple !== null && compareTuple(verTuple, range.fixedTuple) >= 0) {
    return false;
  }
  return true;
}

export function versionInRanges(verTuple, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    if (versionInRange(verTuple, ranges[i])) return true;
  }
  return false;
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
  assertExactKeys(body, ['package', 'version', 'day']);
  return {
    pkg: validatePackageName(body.package, 'package'),
    version: validateVersion(body.version, 'version'),
    day: validateDay(body.day, 'day'),
  };
}

export function validateAdvisoryBody(body) {
  assertExactKeys(body, ['advisory_id', 'package', 'ranges', 'severity', 'likelihood', 'day']);
  return {
    advisory_id: validateId(body.advisory_id, 'advisory_id'),
    pkg: validatePackageName(body.package, 'package'),
    ranges: validateRanges(body.ranges),
    severity: validateInt(body.severity, 0, 100, 'severity'),
    likelihood: validateInt(body.likelihood, 0, 1000, 'likelihood'),
    day: validateDay(body.day, 'day'),
  };
}

export function validateExploitedBody(body) {
  assertExactKeys(body, ['day']);
  return { day: validateDay(body.day, 'day') };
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
    assertExactKeys(item, ['package', 'version']);
    const pkg = validatePackageName(item.package, 'packages[].package');
    const version = validateVersion(item.version, 'packages[].version');
    if (seen.has(pkg)) {
      throw new HttpError(422, 'validation_failed', `Duplicate package in scan: ${pkg}`);
    }
    seen.add(pkg);
    packages.push({ package: pkg, version });
  }
  packages.sort((a, b) => cmpStr(a.package, b.package));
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

export function validateExposuresQuery(searchParams) {
  const seen = new Set();
  for (const [key] of searchParams.entries()) {
    if (key !== 'deployment_id' && key !== 'limit' && key !== 'after') {
      throw new HttpError(422, 'validation_failed', `Unknown query parameter: ${key}`);
    }
    if (seen.has(key)) {
      throw new HttpError(422, 'validation_failed', `Duplicate query parameter: ${key}`);
    }
    seen.add(key);
  }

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

  const deployment_id = seen.has('deployment_id') ? searchParams.get('deployment_id') : null;
  return { deployment_id, limit, after };
}
