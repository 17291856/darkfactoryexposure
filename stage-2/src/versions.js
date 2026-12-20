export const VALID_ECOSYSTEMS = Object.freeze(['plain', 'wren', 'heron', 'crane']);
export const ECOSYSTEM_SET = new Set(VALID_ECOSYSTEMS);

export const MAX_VERSION_LEN = 64;
export const NUMBER_RE = /^(0|[1-9][0-9]{0,8})$/;
export const PLAIN_VERSION_RE = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const WREN_IDENT_RE = /^[0-9A-Za-z-]+$/;
const ALL_DIGITS_RE = /^[0-9]+$/;
const HERON_VERSION_RE =
  /^(?:(0|[1-9][0-9]{0,8})!)?((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(\.dev|a|b|rc|\.post)(0|[1-9][0-9]{0,8}))?$/;
const CRANE_UPSTREAM_RE = /^[0-9][0-9A-Za-z.+~]*$/;
const CRANE_REV_RE = /^[0-9A-Za-z.+~]+$/;

const HERON_SUFFIX_RANK = Object.freeze({
  '.dev': 0,
  a: 1,
  b: 2,
  rc: 3,
  '': 4,
  '.post': 5,
});

export function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpNum(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parsePlain(v) {
  const m = PLAIN_VERSION_RE.exec(v);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  return {
    ecosystem: 'plain',
    major,
    minor,
    patch,
    orderKey: `${major}.${minor}.${patch}`,
  };
}

function comparePlain(a, b) {
  return cmpNum(a.major, b.major) || cmpNum(a.minor, b.minor) || cmpNum(a.patch, b.patch);
}

function parseWren(v) {
  // Format: MAJOR.MINOR.PATCH[-prerelease][+build]
  let left = v;
  const plusIdx = v.indexOf('+');
  if (plusIdx !== -1) {
    const buildStr = v.slice(plusIdx + 1);
    if (buildStr.length === 0) return null;
    const buildParts = buildStr.split('.');
    for (let i = 0; i < buildParts.length; i++) {
      if (!WREN_IDENT_RE.test(buildParts[i])) return null;
    }
    left = v.slice(0, plusIdx);
  }

  let coreStr = left;
  let pre = null;
  const dashIdx = left.indexOf('-');
  if (dashIdx !== -1) {
    const preStr = left.slice(dashIdx + 1);
    if (preStr.length === 0) return null;
    const preParts = preStr.split('.');
    pre = [];
    for (let i = 0; i < preParts.length; i++) {
      const ident = preParts[i];
      if (!WREN_IDENT_RE.test(ident)) return null;
      if (ALL_DIGITS_RE.test(ident)) {
        if (!NUMBER_RE.test(ident)) return null;
        pre.push({ num: true, val: Number(ident) });
      } else {
        pre.push({ num: false, str: ident });
      }
    }
    coreStr = left.slice(0, dashIdx);
  }

  const m = PLAIN_VERSION_RE.exec(coreStr);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);

  let orderKey = `${major}.${minor}.${patch}`;
  if (pre !== null) {
    orderKey += '-' + pre.map((t) => (t.num ? `#${t.val}` : `$${t.str}`)).join('.');
  }

  return {
    ecosystem: 'wren',
    major,
    minor,
    patch,
    pre,
    orderKey,
  };
}

function compareWren(a, b) {
  const core = cmpNum(a.major, b.major) || cmpNum(a.minor, b.minor) || cmpNum(a.patch, b.patch);
  if (core !== 0) return core;

  // No prerelease is NEWER than having a prerelease
  if (a.pre === null && b.pre === null) return 0;
  if (a.pre === null) return 1;
  if (b.pre === null) return -1;

  const len = Math.min(a.pre.length, b.pre.length);
  for (let i = 0; i < len; i++) {
    const ta = a.pre[i];
    const tb = b.pre[i];
    if (ta.num && tb.num) {
      const c = cmpNum(ta.val, tb.val);
      if (c !== 0) return c;
    } else if (ta.num !== tb.num) {
      // CRITICAL SPEC RULE: numeric is NEWER than alphanumeric (alphanumeric < numeric)
      return ta.num ? 1 : -1;
    } else {
      const c = cmpStr(ta.str, tb.str);
      if (c !== 0) return c;
    }
  }
  return cmpNum(a.pre.length, b.pre.length);
}

function parseHeron(v) {
  const m = HERON_VERSION_RE.exec(v);
  if (!m) return null;
  const epoch = m[1] !== undefined ? Number(m[1]) : 0;
  const segs = m[2].split('.').map(Number);
  const rel = [
    segs[0] ?? 0,
    segs[1] ?? 0,
    segs[2] ?? 0,
    segs[3] ?? 0,
    segs[4] ?? 0,
  ];
  const suffixKind = m[3] ?? '';
  const suffixRank = HERON_SUFFIX_RANK[suffixKind];
  const suffixNum = m[4] !== undefined ? Number(m[4]) : 0;

  return {
    ecosystem: 'heron',
    epoch,
    rel,
    suffixRank,
    suffixNum,
    orderKey: `${epoch}!${rel[0]}.${rel[1]}.${rel[2]}.${rel[3]}.${rel[4]}:${suffixRank}:${suffixNum}`,
  };
}

function compareHeron(a, b) {
  const ep = cmpNum(a.epoch, b.epoch);
  if (ep !== 0) return ep;
  for (let i = 0; i < 5; i++) {
    const r = cmpNum(a.rel[i], b.rel[i]);
    if (r !== 0) return r;
  }
  const sr = cmpNum(a.suffixRank, b.suffixRank);
  if (sr !== 0) return sr;
  return cmpNum(a.suffixNum, b.suffixNum);
}

function splitCraneSegments(str) {
  const segs = [];
  let i = 0;
  const n = str.length;
  while (i < n) {
    const ndStart = i;
    while (i < n && (str.charCodeAt(i) < 48 || str.charCodeAt(i) > 57)) {
      i++;
    }
    const nd = str.slice(ndStart, i);

    const dStart = i;
    while (i < n && str.charCodeAt(i) >= 48 && str.charCodeAt(i) <= 57) {
      i++;
    }
    const dStr = str.slice(dStart, i);
    if (dStr.length > 9) return null;
    const dVal = dStr.length === 0 ? 0 : Number(dStr);
    segs.push([nd, dVal]);
  }
  // Remove trailing ("", 0) pairs so orderKey is a 1:1 canonical equivalence class key
  while (segs.length > 0) {
    const last = segs[segs.length - 1];
    if (last[0] === '' && last[1] === 0) {
      segs.pop();
    } else {
      break;
    }
  }
  return segs;
}

function craneCharRank(str, idx) {
  if (idx >= str.length) return 1; // end-of-run
  const code = str.charCodeAt(idx);
  if (code === 126) return 0; // '~'
  if (code === 46) return 200; // '.'
  if (code === 43) return 201; // '+'
  return 2 + code; // ASCII letters 'A'..'Z' (67..92), 'a'..'z' (99..124)
}

function compareCraneNonDigit(a, b) {
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const ra = craneCharRank(a, i);
    const rb = craneCharRank(b, i);
    if (ra !== rb) return ra < rb ? -1 : 1;
  }
  return 0;
}

function compareCraneSegments(sa, sb) {
  const maxLen = Math.max(sa.length, sb.length);
  for (let i = 0; i < maxLen; i++) {
    const pa = i < sa.length ? sa[i] : ['', 0];
    const pb = i < sb.length ? sb[i] : ['', 0];
    const ndCmp = compareCraneNonDigit(pa[0], pb[0]);
    if (ndCmp !== 0) return ndCmp;
    if (pa[1] !== pb[1]) return pa[1] < pb[1] ? -1 : 1;
  }
  return 0;
}

function serializeCraneSegments(segs) {
  return segs.map(([nd, d]) => `${nd}:${d}`).join('|');
}

function parseCrane(v) {
  let epoch = 0;
  let rest = v;
  const colonIdx = v.indexOf(':');
  if (colonIdx !== -1) {
    const epochStr = v.slice(0, colonIdx);
    if (!NUMBER_RE.test(epochStr)) return null;
    epoch = Number(epochStr);
    rest = v.slice(colonIdx + 1);
  }

  let upstream = rest;
  let revision = '0';
  const dashIdx = rest.indexOf('-');
  if (dashIdx !== -1) {
    upstream = rest.slice(0, dashIdx);
    revision = rest.slice(dashIdx + 1);
    if (!CRANE_REV_RE.test(revision)) return null;
  }

  if (!CRANE_UPSTREAM_RE.test(upstream)) return null;

  const upSegs = splitCraneSegments(upstream);
  if (!upSegs) return null;
  const revSegs = splitCraneSegments(revision);
  if (!revSegs) return null;

  return {
    ecosystem: 'crane',
    epoch,
    upSegs,
    revSegs,
    orderKey: `${epoch}/${serializeCraneSegments(upSegs)}/${serializeCraneSegments(revSegs)}`,
  };
}

function compareCrane(a, b) {
  return (
    cmpNum(a.epoch, b.epoch) ||
    compareCraneSegments(a.upSegs, b.upSegs) ||
    compareCraneSegments(a.revSegs, b.revSegs)
  );
}

export function parseEcosystemVersion(ecosystem, version) {
  if (typeof version !== 'string' || version.length === 0 || version.length > MAX_VERSION_LEN) {
    return null;
  }
  switch (ecosystem) {
    case 'plain':
      return parsePlain(version);
    case 'wren':
      return parseWren(version);
    case 'heron':
      return parseHeron(version);
    case 'crane':
      return parseCrane(version);
    default:
      return null;
  }
}

export function compareParsedVersions(a, b) {
  if (a.ecosystem !== b.ecosystem) {
    throw new Error(`Cannot compare versions across ecosystems: ${a.ecosystem} vs ${b.ecosystem}`);
  }
  switch (a.ecosystem) {
    case 'plain':
      return comparePlain(a, b);
    case 'wren':
      return compareWren(a, b);
    case 'heron':
      return compareHeron(a, b);
    case 'crane':
      return compareCrane(a, b);
    default:
      throw new Error(`Unknown ecosystem: ${a.ecosystem}`);
  }
}

export function compareVersionStr(ecosystem, aStr, bStr) {
  const pa = parseEcosystemVersion(ecosystem, aStr);
  const pb = parseEcosystemVersion(ecosystem, bStr);
  if (!pa || !pb) {
    throw new Error(`Invalid version in ecosystem ${ecosystem}`);
  }
  return compareParsedVersions(pa, pb);
}

export function versionInRange(parsedVer, range) {
  if (range.introducedParsed !== null && compareParsedVersions(parsedVer, range.introducedParsed) < 0) {
    return false;
  }
  if (range.fixedParsed !== null && compareParsedVersions(parsedVer, range.fixedParsed) >= 0) {
    return false;
  }
  return true;
}

export function versionInRanges(parsedVer, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    if (versionInRange(parsedVer, ranges[i])) return true;
  }
  return false;
}
