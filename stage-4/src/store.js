import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { computeViaMap, pkgKey } from './graph.js';
import { computeOptimizedPlan } from './planner.js';
import {
  HEX64_RE,
  HttpError,
  assertExactKeys,
  canonicalJson,
  cmpStr,
  compareParsedVersions,
  compileRange,
  isPlainObject,
  parseEcosystemVersion,
  sha256Hex,
  slaDaysForSeverity,
  validateDay,
  validateEcosystem,
  validateId,
  validateInt,
  validatePackageName,
  validateRanges,
  validateRequires,
  validateTokenString,
  validateVersion,
  validateWindows,
  versionInRanges,
} from './validation.js';

export const EXPORT_FORMAT_STAGE1 = 'exposure-stage1-state-v1';
export const EXPORT_FORMAT_STAGE2 = 'exposure-stage2-state-v1';
export const EXPORT_FORMAT_STAGE3 = 'exposure-stage3-state-v1';
export const EXPORT_FORMAT_STAGE4 = 'exposure-stage4-state-v1';
export const EXPORT_FORMAT = EXPORT_FORMAT_STAGE4;

export function expMapKey(depId, advId) {
  return `${depId}\0${advId}`;
}

function idemMapKey(caller, key) {
  return `${caller}\0${key}`;
}

function cmpMoment(d1, s1, d2, s2) {
  if (d1 !== d2) return d1 - d2;
  return s1 - s2;
}

function insertScanSorted(scans, scan) {
  let lo = 0;
  let hi = scans.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (cmpMoment(scans[mid].day, scans[mid].seq, scan.day, scan.seq) <= 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  scans.splice(lo, 0, scan);
}

function lookupLatestChangeAt(list, targetDay, cutoffSeq = Infinity) {
  let best = null;
  for (let i = list.length - 1; i >= 0; i--) {
    const item = list[i];
    if (item.day <= targetDay && item.seq < cutoffSeq) {
      if (best === null || cmpMoment(item.day, item.seq, best.day, best.seq) > 0) {
        best = item;
      }
      if (cutoffSeq === Infinity) {
        // List is sorted by (day, seq), so first match scanning backward is optimal.
        break;
      }
    }
  }
  return best;
}

function lookupLatestScanAt(scans, targetDay, cutoffSeq = Infinity) {
  if (cutoffSeq === Infinity) {
    // Binary search for rightmost scan with day <= targetDay (list is sorted by (day, seq)).
    let lo = 0;
    let hi = scans.length - 1;
    let ans = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (scans[mid].day <= targetDay) {
        ans = scans[mid];
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return ans;
  }
  for (let i = scans.length - 1; i >= 0; i--) {
    const s = scans[i];
    if (s.day <= targetDay && s.seq < cutoffSeq) {
      return s;
    }
  }
  return null;
}

function formatRequires(requires) {
  if (!requires || requires.length === 0) return [];
  return requires.map((r) => ({
    package: r.package,
    range: {
      introduced: r.range.introduced,
      fixed: r.range.fixed,
    },
  }));
}

function formatRanges(ranges) {
  return ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed }));
}

function formatPackagesArray(pkgMap) {
  const packages = [];
  for (const info of pkgMap.values()) {
    packages.push({ ecosystem: info.ecosystem, package: info.package, version: info.version });
  }
  packages.sort((a, b) => cmpStr(a.ecosystem, b.ecosystem) || cmpStr(a.package, b.package));
  return packages;
}

function buildPkgMapFromRawArray(arr) {
  const map = new Map();
  for (let i = 0; i < arr.length; i++) {
    const item = arr[i];
    const parsed = item.parsed || parseEcosystemVersion(item.ecosystem, item.version);
    map.set(pkgKey(item.ecosystem, item.package), {
      ecosystem: item.ecosystem,
      package: item.package,
      version: item.version,
      parsed,
    });
  }
  return map;
}

export function getAcceptedUntil(state, depId, advId, day, cutoffSeq = Infinity) {
  const list = state.acceptancesByPair.get(expMapKey(depId, advId));
  if (!list || list.length === 0) return null;
  let maxUntil = -1;
  for (let i = 0; i < list.length; i++) {
    const acc = list[i];
    if (acc.seq < cutoffSeq && acc.from <= day && day <= acc.until) {
      if (acc.until > maxUntil) maxUntil = acc.until;
    }
  }
  return maxUntil >= 0 ? maxUntil : null;
}

function createEmptyState() {
  return {
    highest_day: 0,
    min_as_of_day: 0,
    min_known_day: 0,
    min_scan_day: 0,
    nextSeq: 1,
    imported_highest_day: null, // null or integer H
    dayMilestones: [], // Array<{ day, seq }> sorted by day ASC (and seq ASC)
    roleTokens: {
      feed: null,
      scanner: null,
      ops: null,
    },
    activeTokens: new Map(), // token -> { type, callerId, team_id? }
    usedTokens: new Set(),
    teams: new Map(), // team_id -> { team_id, token }
    deployments: new Map(), // deployment_id -> { deployment_id, team_id, criticality, windows, packages: Map, last_scan_day, critChanges: [{seq, day, value}], winChanges: [{seq, day, value}], scans: [{seq, day, packages: Map}], everPackages: Set<pkgKey> }
    releasesByPkg: new Map(), // pkgKey -> Map<orderKey, { ecosystem, package, version, parsed, orderKey, day, seq, yanked, yanked_day, requires }>
    freezes: [], // Array<{ deployment_id, from, until, day, seq }>
    freezesByDep: new Map(), // deployment_id -> Array<{ deployment_id, from, until, day, seq }>
    advisories: new Map(), // advisory_id -> { advisory_id, ecosystem, package, initialRanges, initialSeverity, ranges, severity, likelihood, published_day, published_seq, exploited_day, exploited_seq, amended_day, withdrawn_day, withdrawn_seq, amendments: [{seq, day, ranges, severity}] }
    advisoriesByPkg: new Map(), // pkgKey -> Advisory[]
    acceptances: [], // Array<{ seq, deployment_id, advisory_id, from, until }>
    acceptancesByPair: new Map(), // expMapKey -> Array<{ seq, deployment_id, advisory_id, from, until }>
    exposures: new Map(), // expMapKey -> { deployment_id, advisory_id, opened_day, fix_by }
    importedExposureHistory: [], // Array<{ id, deployment_id, advisory_id, opened_day, fix_by, closed_day }>
    importedOpenBaseline: new Map(), // expMapKey -> opened_day (at day = imported_highest_day, seq = 0)
    plans: new Map(), // day -> { day, slots, upgrades }
    idempotency: new Map(), // idemMapKey -> { caller, key, request_hash, status, response }
  };
}

export class ExposureStore {
  constructor(dbPath) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this._initSchema();
    this._prepareStatements();
    this.state = createEmptyState();
    this._loadFromDb();
  }

  close() {
    this.db.close();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS day_milestones (
        day INTEGER PRIMARY KEY,
        seq INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS role_tokens (
        role TEXT PRIMARY KEY,
        token TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS used_tokens (
        token TEXT PRIMARY KEY
      );

      CREATE TABLE IF NOT EXISTS teams (
        team_id TEXT PRIMARY KEY,
        token TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS deployments (
        deployment_id TEXT PRIMARY KEY,
        team_id TEXT NOT NULL,
        criticality INTEGER NOT NULL,
        windows_json TEXT NOT NULL,
        last_scan_day INTEGER
      );

      CREATE TABLE IF NOT EXISTS deployment_packages (
        deployment_id TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        PRIMARY KEY (deployment_id, ecosystem, package)
      );

      CREATE TABLE IF NOT EXISTS deployment_crit_changes (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        criticality INTEGER NOT NULL,
        PRIMARY KEY (deployment_id, day, seq)
      );

      CREATE TABLE IF NOT EXISTS deployment_win_changes (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        windows_json TEXT NOT NULL,
        PRIMARY KEY (deployment_id, day, seq)
      );

      CREATE TABLE IF NOT EXISTS deployment_scans (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        packages_json TEXT NOT NULL,
        PRIMARY KEY (deployment_id, day, seq)
      );

      CREATE TABLE IF NOT EXISTS releases (
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        order_key TEXT NOT NULL,
        version TEXT NOT NULL,
        day INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        yanked_day INTEGER,
        requires_json TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY (ecosystem, package, order_key)
      );

      CREATE TABLE IF NOT EXISTS freezes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        deployment_id TEXT NOT NULL,
        from_day INTEGER NOT NULL,
        until_day INTEGER NOT NULL,
        day INTEGER NOT NULL,
        seq INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS advisories (
        advisory_id TEXT PRIMARY KEY,
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        initial_ranges_json TEXT NOT NULL,
        initial_severity INTEGER NOT NULL,
        ranges_json TEXT NOT NULL,
        severity INTEGER NOT NULL,
        likelihood INTEGER NOT NULL,
        published_day INTEGER NOT NULL,
        published_seq INTEGER NOT NULL,
        exploited_day INTEGER,
        exploited_seq INTEGER,
        amended_day INTEGER,
        withdrawn_day INTEGER,
        withdrawn_seq INTEGER
      );

      CREATE TABLE IF NOT EXISTS advisory_amendments (
        seq INTEGER PRIMARY KEY,
        advisory_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        ranges_json TEXT NOT NULL,
        severity INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS acceptances (
        seq INTEGER PRIMARY KEY,
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        from_day INTEGER NOT NULL,
        until_day INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS exposures (
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        opened_day INTEGER NOT NULL,
        fix_by INTEGER NOT NULL,
        PRIMARY KEY (deployment_id, advisory_id)
      );

      CREATE TABLE IF NOT EXISTS imported_exposure_history (
        id INTEGER PRIMARY KEY,
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        opened_day INTEGER NOT NULL,
        fix_by INTEGER NOT NULL,
        closed_day INTEGER
      );

      CREATE TABLE IF NOT EXISTS imported_open_baseline (
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        opened_day INTEGER NOT NULL,
        PRIMARY KEY (deployment_id, advisory_id)
      );

      CREATE TABLE IF NOT EXISTS plans (
        day INTEGER PRIMARY KEY,
        slots INTEGER NOT NULL,
        upgrades_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS idempotency (
        caller TEXT NOT NULL,
        key TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        status INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        PRIMARY KEY (caller, key)
      );
    `);

    const defaults = [
      ['highest_day', '0'],
      ['min_as_of_day', '0'],
      ['min_known_day', '0'],
      ['min_scan_day', '0'],
      ['next_seq', '1'],
      ['imported_highest_day', ''],
    ];
    const getMeta = this.db.prepare('SELECT v FROM meta WHERE k = ?');
    const insMeta = this.db.prepare('INSERT INTO meta (k, v) VALUES (?, ?)');
    for (const [k, v] of defaults) {
      if (!getMeta.get(k)) {
        insMeta.run(k, v);
      }
    }
  }

  _prepareStatements() {
    this.stmts = {
      setMeta: this.db.prepare('INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)'),
      insertDayMilestone: this.db.prepare(
        'INSERT OR REPLACE INTO day_milestones (day, seq) VALUES (?, ?)'
      ),
      upsertRoleToken: this.db.prepare('INSERT OR REPLACE INTO role_tokens (role, token) VALUES (?, ?)'),
      insertUsedToken: this.db.prepare('INSERT OR IGNORE INTO used_tokens (token) VALUES (?)'),
      upsertTeam: this.db.prepare('INSERT OR REPLACE INTO teams (team_id, token) VALUES (?, ?)'),
      upsertDeployment: this.db.prepare(
        'INSERT OR REPLACE INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, ?)'
      ),
      updateDeploymentMeta: this.db.prepare(
        'UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?'
      ),
      updateDeploymentLastScan: this.db.prepare(
        'UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?'
      ),
      deleteDepPackages: this.db.prepare('DELETE FROM deployment_packages WHERE deployment_id = ?'),
      insertDepPackage: this.db.prepare(
        'INSERT INTO deployment_packages (deployment_id, ecosystem, package, version) VALUES (?, ?, ?, ?)'
      ),
      insertCritChange: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_crit_changes (deployment_id, day, seq, criticality) VALUES (?, ?, ?, ?)'
      ),
      insertWinChange: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_win_changes (deployment_id, day, seq, windows_json) VALUES (?, ?, ?, ?)'
      ),
      insertScan: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_scans (deployment_id, day, seq, packages_json) VALUES (?, ?, ?, ?)'
      ),
      insertRelease: this.db.prepare(
        'INSERT INTO releases (ecosystem, package, order_key, version, day, seq, yanked_day, requires_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ),
      setReleaseYanked: this.db.prepare(
        'UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND order_key = ?'
      ),
      insertFreeze: this.db.prepare(
        'INSERT INTO freezes (deployment_id, from_day, until_day, day, seq) VALUES (?, ?, ?, ?, ?)'
      ),
      insertAdvisory: this.db.prepare(
        `INSERT INTO advisories (
          advisory_id, ecosystem, package, initial_ranges_json, initial_severity,
          ranges_json, severity, likelihood, published_day, published_seq,
          exploited_day, exploited_seq, amended_day, withdrawn_day, withdrawn_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ),
      updateAdvisoryAmended: this.db.prepare(
        'UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? WHERE advisory_id = ?'
      ),
      updateAdvisoryWithdrawn: this.db.prepare(
        'UPDATE advisories SET withdrawn_day = ?, withdrawn_seq = ? WHERE advisory_id = ?'
      ),
      setAdvisoryExploited: this.db.prepare(
        'UPDATE advisories SET exploited_day = ?, exploited_seq = ? WHERE advisory_id = ?'
      ),
      insertAmendment: this.db.prepare(
        'INSERT INTO advisory_amendments (seq, advisory_id, day, ranges_json, severity) VALUES (?, ?, ?, ?, ?)'
      ),
      insertAcceptance: this.db.prepare(
        'INSERT INTO acceptances (seq, deployment_id, advisory_id, from_day, until_day) VALUES (?, ?, ?, ?, ?)'
      ),
      upsertExposure: this.db.prepare(
        'INSERT OR REPLACE INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)'
      ),
      deleteExposure: this.db.prepare(
        'DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?'
      ),
      insertImportedHistory: this.db.prepare(
        'INSERT INTO imported_exposure_history (id, deployment_id, advisory_id, opened_day, fix_by, closed_day) VALUES (?, ?, ?, ?, ?, ?)'
      ),
      insertImportedBaseline: this.db.prepare(
        'INSERT OR REPLACE INTO imported_open_baseline (deployment_id, advisory_id, opened_day) VALUES (?, ?, ?)'
      ),
      insertPlan: this.db.prepare('INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)'),
      insertIdem: this.db.prepare(
        'INSERT OR REPLACE INTO idempotency (caller, key, request_hash, status, response_json) VALUES (?, ?, ?, ?, ?)'
      ),
    };
  }

  _loadFromDb() {
    const s = createEmptyState();

    const metaMap = new Map();
    for (const row of this.db.prepare('SELECT k, v FROM meta').all()) {
      metaMap.set(row.k, row.v);
    }
    s.highest_day = Number(metaMap.get('highest_day') || '0');
    s.min_as_of_day = Number(metaMap.get('min_as_of_day') || '0');
    s.min_known_day = Number(metaMap.get('min_known_day') || '0');
    s.min_scan_day = Number(metaMap.get('min_scan_day') || '0');
    s.nextSeq = Number(metaMap.get('next_seq') || '1');
    const impRaw = metaMap.get('imported_highest_day');
    s.imported_highest_day = impRaw !== undefined && impRaw !== '' ? Number(impRaw) : null;

    for (const row of this.db.prepare('SELECT day, seq FROM day_milestones ORDER BY day ASC').all()) {
      s.dayMilestones.push({ day: Number(row.day), seq: Number(row.seq) });
    }

    for (const row of this.db.prepare('SELECT role, token FROM role_tokens').all()) {
      s.roleTokens[row.role] = row.token;
      s.activeTokens.set(row.token, { type: row.role, callerId: row.role });
    }

    for (const row of this.db.prepare('SELECT token FROM used_tokens').all()) {
      s.usedTokens.add(row.token);
    }

    for (const row of this.db.prepare('SELECT team_id, token FROM teams').all()) {
      s.teams.set(row.team_id, { team_id: row.team_id, token: row.token });
      s.activeTokens.set(row.token, {
        type: 'team',
        team_id: row.team_id,
        callerId: `team:${row.team_id}`,
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, team_id, criticality, windows_json, last_scan_day FROM deployments')
      .all()) {
      s.deployments.set(row.deployment_id, {
        deployment_id: row.deployment_id,
        team_id: row.team_id,
        criticality: Number(row.criticality),
        windows: JSON.parse(row.windows_json),
        packages: new Map(),
        last_scan_day: row.last_scan_day === null ? null : Number(row.last_scan_day),
        critChanges: [],
        winChanges: [],
        scans: [],
        everPackages: new Set(),
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, ecosystem, package, version FROM deployment_packages')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        const parsed = parseEcosystemVersion(row.ecosystem, row.version);
        const pKey = pkgKey(row.ecosystem, row.package);
        dep.packages.set(pKey, {
          ecosystem: row.ecosystem,
          package: row.package,
          version: row.version,
          parsed,
        });
        dep.everPackages.add(pKey);
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, seq, criticality FROM deployment_crit_changes ORDER BY day ASC, seq ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        dep.critChanges.push({
          seq: Number(row.seq),
          day: Number(row.day),
          value: Number(row.criticality),
        });
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, seq, windows_json FROM deployment_win_changes ORDER BY day ASC, seq ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        dep.winChanges.push({
          seq: Number(row.seq),
          day: Number(row.day),
          value: JSON.parse(row.windows_json),
        });
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, seq, packages_json FROM deployment_scans ORDER BY day ASC, seq ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        const pkgMap = buildPkgMapFromRawArray(JSON.parse(row.packages_json));
        for (const pKey of pkgMap.keys()) {
          dep.everPackages.add(pKey);
        }
        dep.scans.push({
          seq: Number(row.seq),
          day: Number(row.day),
          packages: pkgMap,
        });
      }
    }

    for (const row of this.db
      .prepare('SELECT ecosystem, package, order_key, version, day, seq, yanked_day, requires_json FROM releases')
      .all()) {
      const pKey = pkgKey(row.ecosystem, row.package);
      let relMap = s.releasesByPkg.get(pKey);
      if (!relMap) {
        relMap = new Map();
        s.releasesByPkg.set(pKey, relMap);
      }
      const parsed = parseEcosystemVersion(row.ecosystem, row.version);
      const yankedDay = row.yanked_day === null ? null : Number(row.yanked_day);
      const rawReqs = JSON.parse(row.requires_json || '[]');
      const compiledReqs = rawReqs.map((r) => ({
        package: r.package,
        range: compileRange(row.ecosystem, r.range),
      }));
      relMap.set(row.order_key, {
        ecosystem: row.ecosystem,
        package: row.package,
        version: row.version,
        parsed,
        orderKey: row.order_key,
        day: Number(row.day),
        seq: Number(row.seq),
        yanked: yankedDay !== null,
        yanked_day: yankedDay,
        requires: compiledReqs,
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, from_day, until_day, day, seq FROM freezes ORDER BY id ASC')
      .all()) {
      const freeze = {
        deployment_id: row.deployment_id,
        from: Number(row.from_day),
        until: Number(row.until_day),
        day: Number(row.day),
        seq: Number(row.seq),
      };
      s.freezes.push(freeze);
      let list = s.freezesByDep.get(freeze.deployment_id);
      if (!list) {
        list = [];
        s.freezesByDep.set(freeze.deployment_id, list);
      }
      list.push(freeze);
    }

    for (const row of this.db
      .prepare(
        `SELECT advisory_id, ecosystem, package, initial_ranges_json, initial_severity,
                ranges_json, severity, likelihood, published_day, published_seq,
                exploited_day, exploited_seq, amended_day, withdrawn_day, withdrawn_seq
         FROM advisories`
      )
      .all()) {
      const initialRanges = JSON.parse(row.initial_ranges_json).map((r) =>
        compileRange(row.ecosystem, r)
      );
      const currentRanges = JSON.parse(row.ranges_json).map((r) =>
        compileRange(row.ecosystem, r)
      );
      const adv = {
        advisory_id: row.advisory_id,
        ecosystem: row.ecosystem,
        package: row.package,
        initialRanges,
        initialSeverity: Number(row.initial_severity),
        ranges: currentRanges,
        severity: Number(row.severity),
        likelihood: Number(row.likelihood),
        published_day: Number(row.published_day),
        published_seq: Number(row.published_seq),
        exploited_day: row.exploited_day === null ? null : Number(row.exploited_day),
        exploited_seq: row.exploited_seq === null ? null : Number(row.exploited_seq),
        amended_day: row.amended_day === null ? null : Number(row.amended_day),
        withdrawn_day: row.withdrawn_day === null ? null : Number(row.withdrawn_day),
        withdrawn_seq: row.withdrawn_seq === null ? null : Number(row.withdrawn_seq),
        amendments: [],
      };
      s.advisories.set(adv.advisory_id, adv);
      const pKey = pkgKey(adv.ecosystem, adv.package);
      let list = s.advisoriesByPkg.get(pKey);
      if (!list) {
        list = [];
        s.advisoriesByPkg.set(pKey, list);
      }
      list.push(adv);
    }

    for (const row of this.db
      .prepare(
        'SELECT seq, advisory_id, day, ranges_json, severity FROM advisory_amendments ORDER BY day ASC, seq ASC'
      )
      .all()) {
      const adv = s.advisories.get(row.advisory_id);
      if (adv) {
        adv.amendments.push({
          seq: Number(row.seq),
          day: Number(row.day),
          ranges: JSON.parse(row.ranges_json).map((r) => compileRange(adv.ecosystem, r)),
          severity: Number(row.severity),
        });
      }
    }

    for (const row of this.db
      .prepare('SELECT seq, deployment_id, advisory_id, from_day, until_day FROM acceptances ORDER BY seq ASC')
      .all()) {
      const acc = {
        seq: Number(row.seq),
        deployment_id: row.deployment_id,
        advisory_id: row.advisory_id,
        from: Number(row.from_day),
        until: Number(row.until_day),
      };
      s.acceptances.push(acc);
      const k = expMapKey(acc.deployment_id, acc.advisory_id);
      let list = s.acceptancesByPair.get(k);
      if (!list) {
        list = [];
        s.acceptancesByPair.set(k, list);
      }
      list.push(acc);
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, advisory_id, opened_day, fix_by FROM exposures')
      .all()) {
      s.exposures.set(expMapKey(row.deployment_id, row.advisory_id), {
        deployment_id: row.deployment_id,
        advisory_id: row.advisory_id,
        opened_day: Number(row.opened_day),
        fix_by: Number(row.fix_by),
      });
    }

    for (const row of this.db
      .prepare(
        'SELECT id, deployment_id, advisory_id, opened_day, fix_by, closed_day FROM imported_exposure_history ORDER BY id ASC'
      )
      .all()) {
      s.importedExposureHistory.push({
        id: Number(row.id),
        deployment_id: row.deployment_id,
        advisory_id: row.advisory_id,
        opened_day: Number(row.opened_day),
        fix_by: Number(row.fix_by),
        closed_day: row.closed_day === null ? null : Number(row.closed_day),
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, advisory_id, opened_day FROM imported_open_baseline')
      .all()) {
      s.importedOpenBaseline.set(
        expMapKey(row.deployment_id, row.advisory_id),
        Number(row.opened_day)
      );
    }

    for (const row of this.db.prepare('SELECT day, slots, upgrades_json FROM plans').all()) {
      s.plans.set(Number(row.day), {
        day: Number(row.day),
        slots: Number(row.slots),
        upgrades: JSON.parse(row.upgrades_json),
      });
    }

    for (const row of this.db
      .prepare('SELECT caller, key, request_hash, status, response_json FROM idempotency')
      .all()) {
      s.idempotency.set(idemMapKey(row.caller, row.key), {
        caller: row.caller,
        key: row.key,
        request_hash: row.request_hash,
        status: Number(row.status),
        response: JSON.parse(row.response_json),
      });
    }

    this.state = s;
  }

  _runInTx(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const res = fn();
      this.db.exec('COMMIT');
      return res;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  _clearAllTablesInTx() {
    this.db.exec(`
      DELETE FROM day_milestones;
      DELETE FROM role_tokens;
      DELETE FROM used_tokens;
      DELETE FROM teams;
      DELETE FROM deployments;
      DELETE FROM deployment_packages;
      DELETE FROM deployment_crit_changes;
      DELETE FROM deployment_win_changes;
      DELETE FROM deployment_scans;
      DELETE FROM releases;
      DELETE FROM freezes;
      DELETE FROM advisories;
      DELETE FROM advisory_amendments;
      DELETE FROM acceptances;
      DELETE FROM exposures;
      DELETE FROM imported_exposure_history;
      DELETE FROM imported_open_baseline;
      DELETE FROM plans;
      DELETE FROM idempotency;
    `);
  }

  // ---- Timeline & Moment Replay Engine ----

  _cutoffSeqForKnown(known) {
    if (known === null || known === undefined) return Infinity;
    const ms = this.state.dayMilestones;
    for (let i = 0; i < ms.length; i++) {
      if (ms[i].day > known) {
        return ms[i].seq;
      }
    }
    return Infinity;
  }

  /**
   * Replays `(dep, adv)` in strict `(day, seq)` moment order up to `(T, K)`.
   * Optionally injects a not-yet-committed scan `extraScan` (for incremental scan update).
   * Assumes `imported_highest_day === null || T >= imported_highest_day`.
   * Returns `{ opened_day, fix_by, severity, runningVer }` if open at end of `(T, K)`, else `null`.
   */
  _replayPairAt(dep, adv, T, K, extraScan = null) {
    if (adv.published_seq >= K || adv.published_day > T) {
      return null;
    }
    const pKey = pkgKey(adv.ecosystem, adv.package);
    const impH = this.state.imported_highest_day;

    // Build advisory event list (already in strict (day, seq) order).
    const advEvents = [];
    const minSeq = impH !== null ? 1 : 0;

    let runningVer = null;
    let advActive = false;
    let advRanges = null;
    let advSeverity = adv.initialSeverity;
    let openDay = null;

    if (impH !== null) {
      // Seed state at end of day `impH` with `seq = 0` imported baseline.
      // Find latest seq=0 scan on `dep`.
      let baseScan = null;
      for (let i = dep.scans.length - 1; i >= 0; i--) {
        if (dep.scans[i].seq === 0) {
          baseScan = dep.scans[i];
          break;
        }
      }
      if (baseScan) {
        runningVer = baseScan.packages.get(pKey) || null;
      }
      if (adv.published_seq === 0) {
        advActive = true;
        advRanges = adv.initialRanges;
        advSeverity = adv.initialSeverity;
      }
      const baseOpened = this.state.importedOpenBaseline.get(
        expMapKey(dep.deployment_id, adv.advisory_id)
      );
      if (baseOpened !== undefined) {
        openDay = baseOpened;
      }
    }

    if (adv.published_seq >= minSeq && adv.published_seq < K && adv.published_day <= T) {
      advEvents.push({
        kind: 'pub',
        day: adv.published_day,
        seq: adv.published_seq,
        ranges: adv.initialRanges,
        severity: adv.initialSeverity,
      });
    }
    for (let i = 0; i < adv.amendments.length; i++) {
      const am = adv.amendments[i];
      if (am.seq >= minSeq && am.seq < K && am.day <= T) {
        advEvents.push({
          kind: 'amend',
          day: am.day,
          seq: am.seq,
          ranges: am.ranges,
          severity: am.severity,
        });
      }
    }
    if (
      adv.withdrawn_day !== null &&
      adv.withdrawn_seq >= minSeq &&
      adv.withdrawn_seq < K &&
      adv.withdrawn_day <= T
    ) {
      advEvents.push({
        kind: 'withdraw',
        day: adv.withdrawn_day,
        seq: adv.withdrawn_seq,
      });
    }

    // Build effective scan array (dep.scans is already sorted by (day, seq)).
    let scans = dep.scans;
    if (extraScan !== null) {
      scans = dep.scans.slice();
      insertScanSorted(scans, extraScan);
    }

    let si = 0;
    let ai = 0;

    const stepEvaluate = (eventDay) => {
      const holds =
        advActive && runningVer !== null && versionInRanges(runningVer.parsed, advRanges);
      if (holds && openDay === null) {
        openDay = eventDay;
      } else if (!holds && openDay !== null) {
        openDay = null;
      }
    };

    while (true) {
      // Advance `si` to next eligible scan (`day <= T && seq >= minSeq && seq < K`).
      let nextScan = null;
      while (si < scans.length) {
        const sc = scans[si];
        if (sc.day > T) {
          si = scans.length;
          break;
        }
        if (sc.seq >= minSeq && sc.seq < K) {
          nextScan = sc;
          break;
        }
        si++;
      }

      const nextAdv = ai < advEvents.length ? advEvents[ai] : null;
      if (nextScan === null && nextAdv === null) break;

      const pickScan =
        nextScan !== null &&
        (nextAdv === null || cmpMoment(nextScan.day, nextScan.seq, nextAdv.day, nextAdv.seq) < 0);

      if (pickScan) {
        si++;
        runningVer = nextScan.packages.get(pKey) || null;
        stepEvaluate(nextScan.day);
      } else {
        ai++;
        if (nextAdv.kind === 'pub' || nextAdv.kind === 'amend') {
          advActive = true;
          advRanges = nextAdv.ranges;
          advSeverity = nextAdv.severity;
        } else if (nextAdv.kind === 'withdraw') {
          advActive = false;
        }
        stepEvaluate(nextAdv.day);
      }
    }

    if (openDay === null) {
      return null;
    }

    return {
      opened_day: openDay,
      fix_by: openDay + slaDaysForSeverity(advSeverity),
      severity: advSeverity,
      runningVer,
    };
  }

  // ---- Read helpers ----

  getMinAsOfDay() {
    return this.state.min_as_of_day;
  }

  getMinKnownDay() {
    return this.state.min_known_day;
  }

  getHighestDay() {
    return this.state.highest_day;
  }

  getCallerByToken(token) {
    return this.state.activeTokens.get(token) || null;
  }

  hasAdvisory(advisoryId) {
    return this.state.advisories.has(advisoryId);
  }

  getAdvisoryObject(advisoryId) {
    return this.state.advisories.get(advisoryId) || null;
  }

  hasDeployment(deploymentId) {
    return this.state.deployments.has(deploymentId);
  }

  canAccessDeployment(caller, deploymentId) {
    const dep = this.state.deployments.get(deploymentId);
    if (!dep) return false;
    if (caller.type === 'ops') return true;
    if (caller.type === 'team') return dep.team_id === caller.team_id;
    return false;
  }

  formatAdvisory(adv) {
    return {
      advisory_id: adv.advisory_id,
      ecosystem: adv.ecosystem,
      package: adv.package,
      ranges: formatRanges(adv.ranges),
      severity: adv.severity,
      likelihood: adv.likelihood,
      published_day: adv.published_day,
      exploited_day: adv.exploited_day,
      amended_day: adv.amended_day,
      withdrawn_day: adv.withdrawn_day,
    };
  }

  formatDeployment(dep) {
    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality: dep.criticality,
      windows: [...dep.windows],
      packages: formatPackagesArray(dep.packages),
      last_scan_day: dep.last_scan_day,
    };
  }

  formatDeploymentAsOf(dep, targetDay) {
    const critEntry = lookupLatestChangeAt(dep.critChanges, targetDay, Infinity);
    const winEntry = lookupLatestChangeAt(dep.winChanges, targetDay, Infinity);
    const scanEntry = lookupLatestScanAt(dep.scans, targetDay, Infinity);

    const criticality = critEntry ? critEntry.value : dep.criticality;
    const windows = winEntry ? [...winEntry.value] : [...dep.windows];
    const packages = scanEntry ? formatPackagesArray(scanEntry.packages) : [];
    const last_scan_day = scanEntry ? scanEntry.day : null;

    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality,
      windows,
      packages,
      last_scan_day,
    };
  }

  getAdvisory(advisoryId) {
    const adv = this.state.advisories.get(advisoryId);
    if (!adv) {
      throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
    }
    return { advisory: this.formatAdvisory(adv) };
  }

  getDeployment(caller, deploymentId, asOf = null) {
    const dep = this.state.deployments.get(deploymentId);
    if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
      throw new HttpError(404, 'not_found', `Unknown deployment: ${deploymentId}`);
    }
    if (asOf === null) {
      return { deployment: this.formatDeployment(dep) };
    }
    return { deployment: this.formatDeploymentAsOf(dep, asOf) };
  }

  /**
   * Collects all open exposures at `(T, K)` optionally filtered by `caller`, `deployment_id`,
   * `ecosystem`, and `after`.
   */
  _collectOpenExposuresAt(T, K, filters = null) {
    const s = this.state;
    const isCurrent = T === s.highest_day && K === Infinity;
    const impH = s.imported_highest_day;
    const out = [];

    const checkFilters = (depId, advId, dep, adv) => {
      if (!filters) return true;
      if (filters.deployment_id !== null && depId !== filters.deployment_id) return false;
      if (filters.caller && filters.caller.type === 'team' && dep.team_id !== filters.caller.team_id) {
        return false;
      }
      if (filters.ecosystem !== null && adv.ecosystem !== filters.ecosystem) return false;
      if (filters.after !== null) {
        const depCmp = cmpStr(depId, filters.after.deployment_id);
        if (depCmp < 0) return false;
        if (depCmp === 0 && cmpStr(advId, filters.after.advisory_id) <= 0) return false;
      }
      return true;
    };

    if (isCurrent) {
      for (const exp of s.exposures.values()) {
        const dep = s.deployments.get(exp.deployment_id);
        const adv = s.advisories.get(exp.advisory_id);
        if (!checkFilters(exp.deployment_id, exp.advisory_id, dep, adv)) continue;
        out.push({
          deployment_id: exp.deployment_id,
          advisory_id: exp.advisory_id,
          dep,
          adv,
          opened_day: exp.opened_day,
          fix_by: exp.fix_by,
          severity: adv.severity,
        });
      }
      return out;
    }

    if (impH !== null && T < impH) {
      // Pre-import Stage-3 historical day: read directly from preserved imported_exposure_history.
      for (let i = 0; i < s.importedExposureHistory.length; i++) {
        const exp = s.importedExposureHistory[i];
        if (exp.opened_day > T) continue;
        if (exp.closed_day !== null && exp.closed_day <= T) continue;
        const dep = s.deployments.get(exp.deployment_id);
        const adv = s.advisories.get(exp.advisory_id);
        if (!checkFilters(exp.deployment_id, exp.advisory_id, dep, adv)) continue;
        out.push({
          deployment_id: exp.deployment_id,
          advisory_id: exp.advisory_id,
          dep,
          adv,
          opened_day: exp.opened_day,
          fix_by: exp.fix_by,
          severity: adv.initialSeverity,
        });
      }
      return out;
    }

    // Moment replay across candidate (dep, adv) pairs.
    const depsToCheck = [];
    if (filters && filters.deployment_id !== null) {
      const dep = s.deployments.get(filters.deployment_id);
      if (dep) depsToCheck.push(dep);
    } else {
      for (const dep of s.deployments.values()) {
        if (filters && filters.caller && filters.caller.type === 'team' && dep.team_id !== filters.caller.team_id) {
          continue;
        }
        depsToCheck.push(dep);
      }
    }

    for (let di = 0; di < depsToCheck.length; di++) {
      const dep = depsToCheck[di];
      if (dep.everPackages.size === 0) continue;
      for (const pKey of dep.everPackages) {
        const advList = s.advisoriesByPkg.get(pKey);
        if (!advList || advList.length === 0) continue;
        for (let ai = 0; ai < advList.length; ai++) {
          const adv = advList[ai];
          if (adv.published_seq >= K || adv.published_day > T) continue;
          if (!checkFilters(dep.deployment_id, adv.advisory_id, dep, adv)) continue;
          const res = this._replayPairAt(dep, adv, T, K, null);
          if (res !== null) {
            out.push({
              deployment_id: dep.deployment_id,
              advisory_id: adv.advisory_id,
              dep,
              adv,
              opened_day: res.opened_day,
              fix_by: res.fix_by,
              severity: res.severity,
            });
          }
        }
      }
    }

    return out;
  }

  getExposures(caller, { deployment_id, ecosystem, limit, after, as_of = null, known = null }) {
    if (deployment_id !== null) {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }
    }

    const isHistorical = as_of !== null;
    const T = isHistorical ? as_of : this.state.highest_day;
    const K = known !== null ? this._cutoffSeqForKnown(known) : Infinity;

    const list = this._collectOpenExposuresAt(T, K, {
      caller,
      deployment_id,
      ecosystem,
      after,
    });

    list.sort(
      (a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id)
    );

    const has_more = list.length > limit;
    const slice = list.slice(0, limit);

    const depPkgsCache = new Map();
    const depViaCache = new Map();

    const exposures = slice.map((item) => {
      const { dep, adv } = item;

      let pkgsMap = depPkgsCache.get(dep.deployment_id);
      if (pkgsMap === undefined) {
        if (!isHistorical && K === Infinity) {
          pkgsMap = dep.packages;
        } else {
          const scanEntry = lookupLatestScanAt(dep.scans, T, K);
          pkgsMap = scanEntry ? scanEntry.packages : new Map();
        }
        depPkgsCache.set(dep.deployment_id, pkgsMap);
      }

      let viaMap = depViaCache.get(dep.deployment_id);
      if (viaMap === undefined) {
        viaMap = computeViaMap(pkgsMap, this.state.releasesByPkg, K);
        depViaCache.set(dep.deployment_id, viaMap);
      }

      const pKey = pkgKey(adv.ecosystem, adv.package);
      const pkgInfo = pkgsMap.get(pKey);
      const via = viaMap.get(pKey) || [];
      const exploited =
        adv.exploited_day !== null && adv.exploited_seq < K && adv.exploited_day <= T;
      const accepted_until = getAcceptedUntil(
        this.state,
        item.deployment_id,
        item.advisory_id,
        T,
        K
      );
      const overdue = accepted_until === null && T > item.fix_by;

      return {
        deployment_id: item.deployment_id,
        advisory_id: item.advisory_id,
        ecosystem: adv.ecosystem,
        package: adv.package,
        version: pkgInfo.version,
        via,
        opened_day: item.opened_day,
        fix_by: item.fix_by,
        exploited,
        overdue,
        accepted_until,
      };
    });

    return { exposures, has_more };
  }

  getSummary(asOf = null, known = null) {
    const isHistorical = asOf !== null;
    const T = isHistorical ? asOf : this.state.highest_day;
    const K = known !== null ? this._cutoffSeqForKnown(known) : Infinity;

    const list = this._collectOpenExposuresAt(T, K, null);
    const critCache = new Map();

    let open_exposures = 0;
    let overdue = 0;
    let exploited_open = 0;
    let riskBig = 0n;

    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      const { dep, adv } = item;
      open_exposures++;

      let crit = critCache.get(dep.deployment_id);
      if (crit === undefined) {
        if (!isHistorical && K === Infinity) {
          crit = dep.criticality;
        } else {
          const entry = lookupLatestChangeAt(dep.critChanges, T, K);
          crit = entry ? entry.value : dep.criticality;
        }
        critCache.set(dep.deployment_id, crit);
      }

      const isExploited =
        adv.exploited_day !== null && adv.exploited_seq < K && adv.exploited_day <= T;
      const acceptedUntil = getAcceptedUntil(
        this.state,
        item.deployment_id,
        item.advisory_id,
        T,
        K
      );
      const isOverdue = acceptedUntil === null && T > item.fix_by;

      if (isExploited) exploited_open++;
      if (isOverdue) overdue++;

      if (acceptedUntil === null) {
        riskBig +=
          BigInt(crit) *
          BigInt(item.severity) *
          (isExploited ? 10n : 1n) *
          (isOverdue ? 5n : 1n);
      }
    }

    return {
      day: T,
      open_exposures,
      overdue,
      exploited_open,
      risk: Number(riskBig),
    };
  }

  // ---- Idempotency wrapper (Steps 5, 6, 7 + atomic SQLite commit) ----

  _executeIdempotent(callerId, key, requestHash, day, options, executor) {
    const mapKey = idemMapKey(callerId, key);

    // Step 5: repeated key
    const existing = this.state.idempotency.get(mapKey);
    if (existing) {
      if (existing.request_hash !== requestHash) {
        throw new HttpError(
          409,
          'idempotency_key_reuse',
          'Idempotency-Key already used with a different request'
        );
      }
      return { status: existing.status, body: existing.response };
    }

    // Step 6: stale_time
    const allowLateScan = Boolean(options && options.allowLateScan);
    if (allowLateScan) {
      const minAllowed = Math.max(0, this.state.highest_day - 14, this.state.min_scan_day);
      if (day < minAllowed) {
        const refusalBody = {
          error: {
            code: 'stale_time',
            message: `Scan day ${day} is below minimum allowed scan day ${minAllowed}`,
          },
        };
        this._recordIdempotencyRefusal(callerId, key, requestHash, 409, refusalBody);
        return { status: 409, body: refusalBody };
      }
    } else if (day < this.state.highest_day) {
      const refusalBody = {
        error: {
          code: 'stale_time',
          message: `Request day ${day} is lower than highest accepted day ${this.state.highest_day}`,
        },
      };
      this._recordIdempotencyRefusal(callerId, key, requestHash, 409, refusalBody);
      return { status: 409, body: refusalBody };
    }

    // Step 7 + atomic mutation
    const seq = this.state.nextSeq;
    const nextHighestDay = Math.max(this.state.highest_day, day);
    const raisedHighest = day > this.state.highest_day;

    let outcome;
    try {
      outcome = executor(seq, nextHighestDay);
    } catch (err) {
      if (err instanceof HttpError) {
        const refusalBody = {
          error: {
            code: err.code,
            message: err.message,
          },
        };
        this._recordIdempotencyRefusal(callerId, key, requestHash, err.status, refusalBody);
        return { status: err.status, body: refusalBody };
      }
      throw err;
    }

    const nextSeqAfter = seq + 1;
    const responseJson = JSON.stringify(outcome.body);

    this._runInTx(() => {
      outcome.writeDb();
      if (raisedHighest) {
        this.stmts.insertDayMilestone.run(day, seq);
      }
      this.stmts.setMeta.run('highest_day', String(nextHighestDay));
      this.stmts.setMeta.run('next_seq', String(nextSeqAfter));
      this.stmts.insertIdem.run(callerId, key, requestHash, outcome.status, responseJson);
    });

    // Apply in-memory updates ONLY after durable SQLite COMMIT.
    outcome.applyMemory();
    if (raisedHighest) {
      this.state.dayMilestones.push({ day, seq });
    }
    this.state.highest_day = nextHighestDay;
    this.state.nextSeq = nextSeqAfter;
    this.state.idempotency.set(mapKey, {
      caller: callerId,
      key,
      request_hash: requestHash,
      status: outcome.status,
      response: outcome.body,
    });

    return { status: outcome.status, body: outcome.body };
  }

  _recordIdempotencyRefusal(callerId, key, requestHash, status, refusalBody) {
    const responseJson = JSON.stringify(refusalBody);
    this._runInTx(() => {
      this.stmts.insertIdem.run(callerId, key, requestHash, status, responseJson);
    });
    this.state.idempotency.set(idemMapKey(callerId, key), {
      caller: callerId,
      key,
      request_hash: requestHash,
      status,
      response: refusalBody,
    });
  }

  // ---- Mutating domain operations ----

  reset({ feed_token, scanner_token, ops_token, teams, deployments }) {
    const nextState = createEmptyState();
    nextState.roleTokens.feed = feed_token;
    nextState.roleTokens.scanner = scanner_token;
    nextState.roleTokens.ops = ops_token;

    nextState.activeTokens.set(feed_token, { type: 'feed', callerId: 'feed' });
    nextState.activeTokens.set(scanner_token, { type: 'scanner', callerId: 'scanner' });
    nextState.activeTokens.set(ops_token, { type: 'ops', callerId: 'ops' });

    nextState.usedTokens.add(feed_token);
    nextState.usedTokens.add(scanner_token);
    nextState.usedTokens.add(ops_token);

    for (const t of teams) {
      nextState.teams.set(t.team_id, { team_id: t.team_id, token: t.token });
      nextState.activeTokens.set(t.token, {
        type: 'team',
        team_id: t.team_id,
        callerId: `team:${t.team_id}`,
      });
      nextState.usedTokens.add(t.token);
    }

    for (const d of deployments) {
      nextState.deployments.set(d.deployment_id, {
        deployment_id: d.deployment_id,
        team_id: d.team_id,
        criticality: d.criticality,
        windows: [...d.windows],
        packages: new Map(),
        last_scan_day: null,
        critChanges: [{ seq: 0, day: 0, value: d.criticality }],
        winChanges: [{ seq: 0, day: 0, value: [...d.windows] }],
        scans: [],
        everPackages: new Set(),
      });
    }

    this._runInTx(() => {
      this._clearAllTablesInTx();
      this.stmts.setMeta.run('highest_day', '0');
      this.stmts.setMeta.run('min_as_of_day', '0');
      this.stmts.setMeta.run('min_known_day', '0');
      this.stmts.setMeta.run('min_scan_day', '0');
      this.stmts.setMeta.run('next_seq', '1');
      this.stmts.setMeta.run('imported_highest_day', '');
      this.stmts.upsertRoleToken.run('feed', feed_token);
      this.stmts.upsertRoleToken.run('scanner', scanner_token);
      this.stmts.upsertRoleToken.run('ops', ops_token);
      for (const tok of nextState.usedTokens) {
        this.stmts.insertUsedToken.run(tok);
      }
      for (const t of teams) {
        this.stmts.upsertTeam.run(t.team_id, t.token);
      }
      for (const d of deployments) {
        const winJson = JSON.stringify(d.windows);
        this.stmts.upsertDeployment.run(
          d.deployment_id,
          d.team_id,
          d.criticality,
          winJson,
          null
        );
        this.stmts.insertCritChange.run(d.deployment_id, 0, 0, d.criticality);
        this.stmts.insertWinChange.run(d.deployment_id, 0, 0, winJson);
      }
    });

    this.state = nextState;
  }

  rotateToken(caller, key, requestHash, spec) {
    return this._executeIdempotent(caller.callerId, key, requestHash, spec.day, null, () => {
      if (spec.kind === 'team' && !this.state.teams.has(spec.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown team_id: ${spec.team_id}`);
      }
      if (this.state.usedTokens.has(spec.token)) {
        throw new HttpError(409, 'token_taken', 'Token is currently held or was previously held');
      }

      const responseBody =
        spec.kind === 'role'
          ? { token: { role: spec.role, day: spec.day } }
          : { token: { team_id: spec.team_id, day: spec.day } };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          if (spec.kind === 'role') {
            this.stmts.upsertRoleToken.run(spec.role, spec.token);
          } else {
            this.stmts.upsertTeam.run(spec.team_id, spec.token);
          }
          this.stmts.insertUsedToken.run(spec.token);
        },
        applyMemory: () => {
          if (spec.kind === 'role') {
            const oldToken = this.state.roleTokens[spec.role];
            if (oldToken) this.state.activeTokens.delete(oldToken);
            this.state.roleTokens[spec.role] = spec.token;
            this.state.activeTokens.set(spec.token, { type: spec.role, callerId: spec.role });
          } else {
            const team = this.state.teams.get(spec.team_id);
            this.state.activeTokens.delete(team.token);
            team.token = spec.token;
            this.state.activeTokens.set(spec.token, {
              type: 'team',
              team_id: spec.team_id,
              callerId: `team:${spec.team_id}`,
            });
          }
          this.state.usedTokens.add(spec.token);
        },
      };
    });
  }

  publishRelease(caller, key, requestHash, { ecosystem, pkg, version, parsed, day, requires }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const pKey = pkgKey(ecosystem, pkg);
      const existingPkg = this.state.releasesByPkg.get(pKey);
      if (existingPkg && existingPkg.has(parsed.orderKey)) {
        throw new HttpError(
          409,
          'already_released',
          `Release ${ecosystem} ${pkg}@${version} already exists`
        );
      }

      const formattedReqs = formatRequires(requires);
      const reqsJson = JSON.stringify(formattedReqs);
      const responseBody = {
        release: {
          ecosystem,
          package: pkg,
          version,
          day,
          requires: formattedReqs,
        },
      };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertRelease.run(
            ecosystem,
            pkg,
            parsed.orderKey,
            version,
            day,
            seq,
            null,
            reqsJson
          );
        },
        applyMemory: () => {
          let relMap = this.state.releasesByPkg.get(pKey);
          if (!relMap) {
            relMap = new Map();
            this.state.releasesByPkg.set(pKey, relMap);
          }
          relMap.set(parsed.orderKey, {
            ecosystem,
            package: pkg,
            version,
            parsed,
            orderKey: parsed.orderKey,
            day,
            seq,
            yanked: false,
            yanked_day: null,
            requires: requires || [],
          });
        },
      };
    });
  }

  yankRelease(caller, key, requestHash, { ecosystem, pkg, version, parsed, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, () => {
      const pKey = pkgKey(ecosystem, pkg);
      const relMap = this.state.releasesByPkg.get(pKey);
      const rel = relMap ? relMap.get(parsed.orderKey) : null;
      if (!rel) {
        throw new HttpError(
          409,
          'unknown_release',
          `Release ${ecosystem} ${pkg}@${version} has not been published`
        );
      }
      if (rel.yanked) {
        throw new HttpError(
          409,
          'already_yanked',
          `Release ${ecosystem} ${pkg}@${rel.version} is already yanked`
        );
      }

      const responseBody = {
        yank: {
          ecosystem,
          package: pkg,
          version: rel.version,
          day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.setReleaseYanked.run(day, ecosystem, pkg, rel.orderKey);
        },
        applyMemory: () => {
          rel.yanked = true;
          rel.yanked_day = day;
        },
      };
    });
  }

  createFreeze(caller, key, requestHash, { deployment_id, from, until, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }

      const freeze = { deployment_id, from, until, day, seq };
      const responseBody = { freeze: { deployment_id, from, until, day } };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertFreeze.run(deployment_id, from, until, day, seq);
        },
        applyMemory: () => {
          this.state.freezes.push(freeze);
          let list = this.state.freezesByDep.get(deployment_id);
          if (!list) {
            list = [];
            this.state.freezesByDep.set(deployment_id, list);
          }
          list.push(freeze);
        },
      };
    });
  }

  publishAdvisory(
    caller,
    key,
    requestHash,
    { advisory_id, ecosystem, pkg, ranges, severity, likelihood, day }
  ) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      if (this.state.advisories.has(advisory_id)) {
        throw new HttpError(409, 'already_exists', `Advisory ${advisory_id} already exists`);
      }

      const pKey = pkgKey(ecosystem, pkg);
      const adv = {
        advisory_id,
        ecosystem,
        package: pkg,
        initialRanges: ranges,
        initialSeverity: severity,
        ranges,
        severity,
        likelihood,
        published_day: day,
        published_seq: seq,
        exploited_day: null,
        exploited_seq: null,
        amended_day: null,
        withdrawn_day: null,
        withdrawn_seq: null,
        amendments: [],
      };
      const rangesJson = JSON.stringify(formatRanges(ranges));
      const fixBy = day + slaDaysForSeverity(severity);

      const newExposures = [];
      for (const dep of this.state.deployments.values()) {
        const running = dep.packages.get(pKey);
        if (running && versionInRanges(running.parsed, ranges)) {
          newExposures.push({
            deployment_id: dep.deployment_id,
            advisory_id,
            opened_day: day,
            fix_by: fixBy,
          });
        }
      }

      const responseBody = { advisory: this.formatAdvisory(adv) };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertAdvisory.run(
            advisory_id,
            ecosystem,
            pkg,
            rangesJson,
            severity,
            rangesJson,
            severity,
            likelihood,
            day,
            seq,
            null,
            null,
            null,
            null,
            null
          );
          for (const exp of newExposures) {
            this.stmts.upsertExposure.run(
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by
            );
          }
        },
        applyMemory: () => {
          this.state.advisories.set(advisory_id, adv);
          let advList = this.state.advisoriesByPkg.get(pKey);
          if (!advList) {
            advList = [];
            this.state.advisoriesByPkg.set(pKey, advList);
          }
          advList.push(adv);
          for (const exp of newExposures) {
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
        },
      };
    });
  }

  amendAdvisory(caller, key, requestHash, advisoryId, { day, ranges, severity }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const adv = this.state.advisories.get(advisoryId);
      if (!adv) {
        throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
      }
      if (adv.withdrawn_day !== null) {
        throw new HttpError(409, 'withdrawn', `Advisory ${advisoryId} has been withdrawn`);
      }

      const nextRanges = ranges !== undefined ? ranges : adv.ranges;
      const nextSeverity = severity !== undefined ? severity : adv.severity;
      const nextRangesJson = JSON.stringify(formatRanges(nextRanges));
      const nextSla = slaDaysForSeverity(nextSeverity);
      const pKey = pkgKey(adv.ecosystem, adv.package);

      const toUpsert = [];
      const toDelete = [];

      for (const dep of this.state.deployments.values()) {
        const running = dep.packages.get(pKey);
        const eKey = expMapKey(dep.deployment_id, advisoryId);
        const existing = this.state.exposures.get(eKey);
        const holdsNow = running !== undefined && versionInRanges(running.parsed, nextRanges);

        if (existing && !holdsNow) {
          toDelete.push(existing);
        } else if (existing && holdsNow) {
          const newFixBy = existing.opened_day + nextSla;
          if (newFixBy !== existing.fix_by) {
            toUpsert.push({
              deployment_id: dep.deployment_id,
              advisory_id: advisoryId,
              opened_day: existing.opened_day,
              fix_by: newFixBy,
            });
          }
        } else if (!existing && holdsNow) {
          toUpsert.push({
            deployment_id: dep.deployment_id,
            advisory_id: advisoryId,
            opened_day: day,
            fix_by: day + nextSla,
          });
        }
      }

      const amendment = { seq, day, ranges: nextRanges, severity: nextSeverity };
      const responseBody = {
        advisory: {
          ...this.formatAdvisory(adv),
          ranges: formatRanges(nextRanges),
          severity: nextSeverity,
          amended_day: day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertAmendment.run(seq, advisoryId, day, nextRangesJson, nextSeverity);
          this.stmts.updateAdvisoryAmended.run(nextRangesJson, nextSeverity, day, advisoryId);
          for (const exp of toDelete) {
            this.stmts.deleteExposure.run(exp.deployment_id, exp.advisory_id);
          }
          for (const exp of toUpsert) {
            this.stmts.upsertExposure.run(
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by
            );
          }
        },
        applyMemory: () => {
          adv.ranges = nextRanges;
          adv.severity = nextSeverity;
          adv.amended_day = day;
          adv.amendments.push(amendment);
          for (const exp of toDelete) {
            this.state.exposures.delete(expMapKey(exp.deployment_id, exp.advisory_id));
          }
          for (const exp of toUpsert) {
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
        },
      };
    });
  }

  withdrawAdvisory(caller, key, requestHash, advisoryId, { day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const adv = this.state.advisories.get(advisoryId);
      if (!adv) {
        throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
      }
      if (adv.withdrawn_day !== null) {
        throw new HttpError(409, 'withdrawn', `Advisory ${advisoryId} is already withdrawn`);
      }

      const toDelete = [];
      for (const exp of this.state.exposures.values()) {
        if (exp.advisory_id === advisoryId) {
          toDelete.push(exp);
        }
      }

      const responseBody = {
        advisory: {
          ...this.formatAdvisory(adv),
          withdrawn_day: day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.updateAdvisoryWithdrawn.run(day, seq, advisoryId);
          for (const exp of toDelete) {
            this.stmts.deleteExposure.run(exp.deployment_id, exp.advisory_id);
          }
        },
        applyMemory: () => {
          adv.withdrawn_day = day;
          adv.withdrawn_seq = seq;
          for (const exp of toDelete) {
            this.state.exposures.delete(expMapKey(exp.deployment_id, exp.advisory_id));
          }
        },
      };
    });
  }

  markAdvisoryExploited(caller, key, requestHash, advisoryId, { day, since }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const adv = this.state.advisories.get(advisoryId);
      if (!adv) {
        throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
      }
      if (adv.withdrawn_day !== null) {
        throw new HttpError(409, 'withdrawn', `Advisory ${advisoryId} has been withdrawn`);
      }
      if (since !== undefined && since < adv.published_day) {
        throw new HttpError(
          409,
          'before_publication',
          `Exploit since day ${since} is earlier than advisory publication day ${adv.published_day}`
        );
      }
      if (adv.exploited_day !== null) {
        throw new HttpError(409, 'already_exploited', `Advisory ${advisoryId} is already exploited`);
      }

      const exploitedDay = since !== undefined ? since : day;
      const responseBody = {
        advisory: {
          ...this.formatAdvisory(adv),
          exploited_day: exploitedDay,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.setAdvisoryExploited.run(exploitedDay, seq, advisoryId);
        },
        applyMemory: () => {
          adv.exploited_day = exploitedDay;
          adv.exploited_seq = seq;
        },
      };
    });
  }

  submitScan(caller, key, requestHash, deploymentId, { day, packages }) {
    return this._executeIdempotent(
      caller.callerId,
      key,
      requestHash,
      day,
      { allowLateScan: true },
      (seq, nextHighestDay) => {
        const dep = this.state.deployments.get(deploymentId);
        if (!dep) {
          throw new HttpError(404, 'not_found', `Unknown deployment: ${deploymentId}`);
        }

        const nextPkgMap = new Map();
        for (const item of packages) {
          const pKey = pkgKey(item.ecosystem, item.package);
          const relMap = this.state.releasesByPkg.get(pKey);
          const rel = relMap ? relMap.get(item.parsed.orderKey) : null;
          if (!rel) {
            throw new HttpError(
              409,
              'unknown_release',
              `Release ${item.ecosystem} ${item.package}@${item.version} has not been published`
            );
          }
          nextPkgMap.set(pKey, {
            ecosystem: item.ecosystem,
            package: item.package,
            version: item.version,
            parsed: item.parsed,
          });
        }

        const scanRecord = { seq, day, packages: nextPkgMap };
        const candidateScans = dep.scans.slice();
        insertScanSorted(candidateScans, scanRecord);
        const latestScan = candidateScans[candidateScans.length - 1];
        const postDepPackages = latestScan.packages;
        const postLastScanDay = latestScan.day;
        const latestChanged = latestScan.seq === seq;

        // Recompute materialized current exposures on `dep` via exact moment replay
        // for all advisories touching any package ever run by `dep` or in this scan.
        const touchedPkgKeys = new Set(dep.everPackages);
        for (const pKey of nextPkgMap.keys()) {
          touchedPkgKeys.add(pKey);
        }

        const toUpsert = [];
        const toDelete = [];
        for (const pKey of touchedPkgKeys) {
          const advList = this.state.advisoriesByPkg.get(pKey);
          if (!advList || advList.length === 0) continue;
          for (let i = 0; i < advList.length; i++) {
            const adv = advList[i];
            const eKey = expMapKey(deploymentId, adv.advisory_id);
            const existing = this.state.exposures.get(eKey);
            if (adv.withdrawn_day !== null) {
              if (existing) toDelete.push(existing);
              continue;
            }
            const res = this._replayPairAt(dep, adv, nextHighestDay, Infinity, scanRecord);
            if (res === null) {
              if (existing) toDelete.push(existing);
            } else {
              if (!existing || existing.opened_day !== res.opened_day || existing.fix_by !== res.fix_by) {
                toUpsert.push({
                  deployment_id: deploymentId,
                  advisory_id: adv.advisory_id,
                  opened_day: res.opened_day,
                  fix_by: res.fix_by,
                });
              }
            }
          }
        }

        const scanPackagesFormatted = packages.map((p) => ({
          ecosystem: p.ecosystem,
          package: p.package,
          version: p.version,
        }));
        const scanPackagesJson = JSON.stringify(scanPackagesFormatted);

        const responseBody = {
          deployment: {
            deployment_id: dep.deployment_id,
            team_id: dep.team_id,
            criticality: dep.criticality,
            windows: [...dep.windows],
            packages: formatPackagesArray(postDepPackages),
            last_scan_day: postLastScanDay,
          },
        };

        return {
          status: 200,
          body: responseBody,
          writeDb: () => {
            this.stmts.insertScan.run(deploymentId, day, seq, scanPackagesJson);
            if (latestChanged) {
              this.stmts.updateDeploymentLastScan.run(postLastScanDay, deploymentId);
              this.stmts.deleteDepPackages.run(deploymentId);
              for (const item of postDepPackages.values()) {
                this.stmts.insertDepPackage.run(
                  deploymentId,
                  item.ecosystem,
                  item.package,
                  item.version
                );
              }
            }
            for (const exp of toDelete) {
              this.stmts.deleteExposure.run(exp.deployment_id, exp.advisory_id);
            }
            for (const exp of toUpsert) {
              this.stmts.upsertExposure.run(
                exp.deployment_id,
                exp.advisory_id,
                exp.opened_day,
                exp.fix_by
              );
            }
          },
          applyMemory: () => {
            insertScanSorted(dep.scans, scanRecord);
            for (const pKey of nextPkgMap.keys()) {
              dep.everPackages.add(pKey);
            }
            if (latestChanged) {
              dep.packages = postDepPackages;
              dep.last_scan_day = postLastScanDay;
            }
            for (const exp of toDelete) {
              this.state.exposures.delete(expMapKey(exp.deployment_id, exp.advisory_id));
            }
            for (const exp of toUpsert) {
              this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
            }
          },
        };
      }
    );
  }

  changeDeployment(caller, key, requestHash, deploymentId, change) {
    return this._executeIdempotent(caller.callerId, key, requestHash, change.day, null, (seq) => {
      const dep = this.state.deployments.get(deploymentId);
      if (!dep) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deploymentId}`);
      }

      const nextCriticality =
        change.criticality !== undefined ? change.criticality : dep.criticality;
      const nextWindows = change.windows !== undefined ? [...change.windows] : [...dep.windows];
      const nextWindowsJson = JSON.stringify(nextWindows);

      const responseBody = {
        deployment: {
          deployment_id: dep.deployment_id,
          team_id: dep.team_id,
          criticality: nextCriticality,
          windows: nextWindows,
          packages: formatPackagesArray(dep.packages),
          last_scan_day: dep.last_scan_day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.updateDeploymentMeta.run(nextCriticality, nextWindowsJson, deploymentId);
          if (change.criticality !== undefined) {
            this.stmts.insertCritChange.run(deploymentId, change.day, seq, nextCriticality);
          }
          if (change.windows !== undefined) {
            this.stmts.insertWinChange.run(deploymentId, change.day, seq, nextWindowsJson);
          }
        },
        applyMemory: () => {
          dep.criticality = nextCriticality;
          dep.windows = nextWindows;
          if (change.criticality !== undefined) {
            dep.critChanges.push({ seq, day: change.day, value: nextCriticality });
          }
          if (change.windows !== undefined) {
            dep.winChanges.push({ seq, day: change.day, value: [...nextWindows] });
          }
        },
      };
    });
  }

  createAcceptance(caller, key, requestHash, { deployment_id, advisory_id, until, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, (seq) => {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }
      if (!this.state.exposures.has(expMapKey(deployment_id, advisory_id))) {
        throw new HttpError(
          409,
          'not_exposed',
          `Deployment ${deployment_id} does not currently have an open exposure to ${advisory_id}`
        );
      }

      const acc = { seq, deployment_id, advisory_id, from: day, until };
      const responseBody = {
        acceptance: {
          deployment_id,
          advisory_id,
          from: day,
          until,
        },
      };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertAcceptance.run(seq, deployment_id, advisory_id, day, until);
        },
        applyMemory: () => {
          this.state.acceptances.push(acc);
          const k = expMapKey(deployment_id, advisory_id);
          let list = this.state.acceptancesByPair.get(k);
          if (!list) {
            list = [];
            this.state.acceptancesByPair.set(k, list);
          }
          list.push(acc);
        },
      };
    });
  }

  createPlan(caller, key, requestHash, { day, slots }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, null, () => {
      if (this.state.plans.has(day)) {
        throw new HttpError(409, 'already_planned', `Plan already exists for day ${day}`);
      }

      const upgrades = computeOptimizedPlan(this.state, day, slots);
      const plan = { day, slots, upgrades };
      const upgradesJson = JSON.stringify(upgrades);
      const responseBody = { plan };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertPlan.run(day, slots, upgradesJson);
        },
        applyMemory: () => {
          this.state.plans.set(day, plan);
        },
      };
    });
  }

  // ---- State transfer (Stage 4 export + Stage 1/2/3/4 import) ----

  exportState() {
    const s = this.state;

    const teams = Array.from(s.teams.values())
      .map((t) => ({ team_id: t.team_id, token: t.token }))
      .sort((a, b) => cmpStr(a.team_id, b.team_id));

    const deployments = Array.from(s.deployments.values())
      .map((dep) => ({
        ...this.formatDeployment(dep),
        crit_changes: dep.critChanges.map((c) => ({
          day: c.day,
          seq: c.seq,
          criticality: c.value,
        })),
        win_changes: dep.winChanges.map((w) => ({
          day: w.day,
          seq: w.seq,
          windows: [...w.value],
        })),
        scans: dep.scans.map((sc) => ({
          day: sc.day,
          seq: sc.seq,
          packages: formatPackagesArray(sc.packages),
        })),
      }))
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id));

    const releasesRaw = [];
    const yanksRaw = [];
    for (const relMap of s.releasesByPkg.values()) {
      for (const rel of relMap.values()) {
        releasesRaw.push(rel);
        if (rel.yanked) {
          yanksRaw.push(rel);
        }
      }
    }
    const sortReleases = (a, b) =>
      cmpStr(a.ecosystem, b.ecosystem) ||
      cmpStr(a.package, b.package) ||
      compareParsedVersions(a.parsed, b.parsed);

    releasesRaw.sort(sortReleases);
    yanksRaw.sort(sortReleases);

    const releases = releasesRaw.map((rel) => ({
      ecosystem: rel.ecosystem,
      package: rel.package,
      version: rel.version,
      day: rel.day,
      seq: rel.seq,
      requires: formatRequires(rel.requires),
    }));

    const yanks = yanksRaw.map((rel) => ({
      ecosystem: rel.ecosystem,
      package: rel.package,
      version: rel.version,
      day: rel.yanked_day,
    }));

    const freezes = s.freezes
      .map((f) => ({
        deployment_id: f.deployment_id,
        from: f.from,
        until: f.until,
        day: f.day,
        seq: f.seq,
      }))
      .sort(
        (a, b) =>
          cmpStr(a.deployment_id, b.deployment_id) ||
          a.from - b.from ||
          a.until - b.until ||
          a.day - b.day ||
          a.seq - b.seq
      );

    const advisories = Array.from(s.advisories.values())
      .map((adv) => ({
        advisory_id: adv.advisory_id,
        ecosystem: adv.ecosystem,
        package: adv.package,
        initial_ranges: formatRanges(adv.initialRanges),
        initial_severity: adv.initialSeverity,
        ranges: formatRanges(adv.ranges),
        severity: adv.severity,
        likelihood: adv.likelihood,
        published_day: adv.published_day,
        published_seq: adv.published_seq,
        exploited_day: adv.exploited_day,
        exploited_seq: adv.exploited_seq,
        amended_day: adv.amended_day,
        withdrawn_day: adv.withdrawn_day,
        withdrawn_seq: adv.withdrawn_seq,
        amendments: adv.amendments.map((am) => ({
          seq: am.seq,
          day: am.day,
          ranges: formatRanges(am.ranges),
          severity: am.severity,
        })),
      }))
      .sort((a, b) => cmpStr(a.advisory_id, b.advisory_id));

    const acceptances = s.acceptances
      .map((a) => ({
        seq: a.seq,
        deployment_id: a.deployment_id,
        advisory_id: a.advisory_id,
        from: a.from,
        until: a.until,
      }))
      .sort((a, b) => a.seq - b.seq);

    const exposures = Array.from(s.exposures.values())
      .map((e) => ({
        deployment_id: e.deployment_id,
        advisory_id: e.advisory_id,
        opened_day: e.opened_day,
        fix_by: e.fix_by,
      }))
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id));

    const imported_exposure_history = s.importedExposureHistory
      .map((h) => ({
        id: h.id,
        deployment_id: h.deployment_id,
        advisory_id: h.advisory_id,
        opened_day: h.opened_day,
        fix_by: h.fix_by,
        closed_day: h.closed_day,
      }))
      .sort((a, b) => a.id - b.id);

    const imported_open_baseline = Array.from(s.importedOpenBaseline.entries())
      .map(([k, opened_day]) => {
        const [deployment_id, advisory_id] = k.split('\0');
        return { deployment_id, advisory_id, opened_day };
      })
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id));

    const day_milestones = s.dayMilestones.map((m) => ({ day: m.day, seq: m.seq }));

    const plans = Array.from(s.plans.values())
      .map((p) => ({
        day: p.day,
        slots: p.slots,
        upgrades: p.upgrades
          .map((u) => ({
            deployment_id: u.deployment_id,
            ecosystem: u.ecosystem,
            package: u.package,
            version: u.version,
          }))
          .sort(
            (a, b) =>
              cmpStr(a.deployment_id, b.deployment_id) ||
              cmpStr(a.ecosystem, b.ecosystem) ||
              cmpStr(a.package, b.package)
          ),
      }))
      .sort((a, b) => a.day - b.day);

    const used_tokens = Array.from(s.usedTokens).sort(cmpStr);

    const idempotency = Array.from(s.idempotency.values())
      .map((r) => ({
        caller: r.caller,
        key: r.key,
        request_hash: r.request_hash,
        status: r.status,
        response: r.response,
      }))
      .sort((a, b) => cmpStr(a.caller, b.caller) || cmpStr(a.key, b.key));

    const exportedState = {
      highest_day: s.highest_day,
      min_as_of_day: s.min_as_of_day,
      min_known_day: s.min_known_day,
      min_scan_day: s.min_scan_day,
      next_seq: s.nextSeq,
      imported_highest_day: s.imported_highest_day,
      day_milestones,
      role_tokens: {
        feed: s.roleTokens.feed,
        scanner: s.roleTokens.scanner,
        ops: s.roleTokens.ops,
      },
      used_tokens,
      teams,
      deployments,
      releases,
      yanks,
      freezes,
      advisories,
      acceptances,
      exposures,
      imported_exposure_history,
      imported_open_baseline,
      plans,
      idempotency,
    };

    const checksum = sha256Hex(canonicalJson(exportedState));
    return {
      format: EXPORT_FORMAT_STAGE4,
      checksum,
      state: exportedState,
    };
  }

  importState(doc) {
    assertExactKeys(doc, ['format', 'checksum', 'state']);
    const isStage1 = doc.format === EXPORT_FORMAT_STAGE1;
    const isStage2 = doc.format === EXPORT_FORMAT_STAGE2;
    const isStage3 = doc.format === EXPORT_FORMAT_STAGE3;
    const isStage4 = doc.format === EXPORT_FORMAT_STAGE4;
    if (!isStage1 && !isStage2 && !isStage3 && !isStage4) {
      throw new HttpError(422, 'validation_failed', 'Unsupported or foreign export format');
    }
    if (typeof doc.checksum !== 'string' || !HEX64_RE.test(doc.checksum)) {
      throw new HttpError(422, 'validation_failed', 'Invalid checksum format');
    }
    if (!isPlainObject(doc.state)) {
      throw new HttpError(422, 'validation_failed', 'Invalid state object');
    }
    const computed = sha256Hex(canonicalJson(doc.state));
    if (computed !== doc.checksum) {
      throw new HttpError(422, 'validation_failed', 'Export checksum mismatch');
    }

    const raw = doc.state;
    if (isStage1) {
      assertExactKeys(raw, [
        'highest_day',
        'role_tokens',
        'used_tokens',
        'teams',
        'deployments',
        'releases',
        'advisories',
        'exposures',
        'plans',
        'idempotency',
      ]);
    } else if (isStage2) {
      assertExactKeys(raw, [
        'highest_day',
        'role_tokens',
        'used_tokens',
        'teams',
        'deployments',
        'releases',
        'yanks',
        'freezes',
        'advisories',
        'exposures',
        'plans',
        'idempotency',
      ]);
    } else if (isStage3) {
      assertExactKeys(raw, [
        'highest_day',
        'min_as_of_day',
        'role_tokens',
        'used_tokens',
        'teams',
        'deployments',
        'releases',
        'yanks',
        'freezes',
        'advisories',
        'exposures',
        'exposure_history',
        'plans',
        'idempotency',
      ]);
    } else {
      assertExactKeys(raw, [
        'highest_day',
        'min_as_of_day',
        'min_known_day',
        'min_scan_day',
        'next_seq',
        'imported_highest_day',
        'day_milestones',
        'role_tokens',
        'used_tokens',
        'teams',
        'deployments',
        'releases',
        'yanks',
        'freezes',
        'advisories',
        'acceptances',
        'exposures',
        'imported_exposure_history',
        'imported_open_baseline',
        'plans',
        'idempotency',
      ]);
    }

    const nextState = createEmptyState();
    nextState.highest_day = validateDay(raw.highest_day, 'state.highest_day');

    if (isStage4) {
      nextState.min_as_of_day = validateDay(raw.min_as_of_day, 'state.min_as_of_day');
      nextState.min_known_day = validateDay(raw.min_known_day, 'state.min_known_day');
      nextState.min_scan_day = validateDay(raw.min_scan_day, 'state.min_scan_day');
      nextState.nextSeq = validateInt(raw.next_seq, 1, Number.MAX_SAFE_INTEGER, 'state.next_seq');
      if (
        nextState.min_as_of_day > nextState.highest_day ||
        nextState.min_known_day > nextState.highest_day ||
        nextState.min_scan_day > nextState.highest_day
      ) {
        throw new HttpError(422, 'validation_failed', 'Floor day exceeds highest_day');
      }
      if (raw.imported_highest_day === null) {
        nextState.imported_highest_day = null;
      } else {
        nextState.imported_highest_day = validateDay(
          raw.imported_highest_day,
          'state.imported_highest_day'
        );
        if (nextState.imported_highest_day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'imported_highest_day exceeds highest_day');
        }
      }
      if (!Array.isArray(raw.day_milestones)) {
        throw new HttpError(422, 'validation_failed', 'day_milestones must be an array');
      }
      let prevDay = -1;
      let prevSeq = 0;
      for (const m of raw.day_milestones) {
        assertExactKeys(m, ['day', 'seq']);
        const mDay = validateDay(m.day, 'day_milestones[].day');
        const mSeq = validateInt(m.seq, 1, nextState.nextSeq - 1, 'day_milestones[].seq');
        if (mDay <= prevDay || mDay > nextState.highest_day || mSeq <= prevSeq) {
          throw new HttpError(422, 'validation_failed', 'Invalid day_milestones ordering');
        }
        nextState.dayMilestones.push({ day: mDay, seq: mSeq });
        prevDay = mDay;
        prevSeq = mSeq;
      }
    } else if (isStage3) {
      nextState.min_as_of_day = validateDay(raw.min_as_of_day, 'state.min_as_of_day');
      if (nextState.min_as_of_day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'min_as_of_day exceeds highest_day');
      }
      nextState.min_known_day = nextState.highest_day;
      nextState.min_scan_day = nextState.highest_day;
      nextState.imported_highest_day = nextState.highest_day;
      nextState.nextSeq = 1;
    } else {
      nextState.min_as_of_day = nextState.highest_day;
      nextState.min_known_day = nextState.highest_day;
      nextState.min_scan_day = nextState.highest_day;
      nextState.imported_highest_day = nextState.highest_day;
      nextState.nextSeq = 1;
    }

    // role_tokens
    assertExactKeys(raw.role_tokens, ['feed', 'scanner', 'ops']);
    const rt = raw.role_tokens;
    const allNull = rt.feed === null && rt.scanner === null && rt.ops === null;
    const allStr = rt.feed !== null && rt.scanner !== null && rt.ops !== null;
    if (!allNull && !allStr) {
      throw new HttpError(422, 'validation_failed', 'role_tokens must all be strings or all be null');
    }

    if (!Array.isArray(raw.used_tokens)) {
      throw new HttpError(422, 'validation_failed', 'used_tokens must be an array');
    }
    for (const tok of raw.used_tokens) {
      const validTok = validateTokenString(tok, 'used_tokens[]');
      if (nextState.usedTokens.has(validTok)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate token in used_tokens');
      }
      nextState.usedTokens.add(validTok);
    }

    if (allStr) {
      for (const role of ['feed', 'scanner', 'ops']) {
        const tok = validateTokenString(rt[role], `role_tokens.${role}`);
        if (nextState.activeTokens.has(tok)) {
          throw new HttpError(422, 'validation_failed', 'Duplicate active token');
        }
        if (!nextState.usedTokens.has(tok)) {
          throw new HttpError(422, 'validation_failed', 'Active role token missing from used_tokens');
        }
        nextState.roleTokens[role] = tok;
        nextState.activeTokens.set(tok, { type: role, callerId: role });
      }
    }

    // teams
    if (!Array.isArray(raw.teams)) {
      throw new HttpError(422, 'validation_failed', 'teams must be an array');
    }
    if (allNull && raw.teams.length > 0) {
      throw new HttpError(422, 'validation_failed', 'teams cannot exist without role_tokens');
    }
    for (const t of raw.teams) {
      assertExactKeys(t, ['team_id', 'token']);
      const team_id = validateId(t.team_id, 'teams[].team_id');
      const token = validateTokenString(t.token, 'teams[].token');
      if (nextState.teams.has(team_id)) {
        throw new HttpError(422, 'validation_failed', `Duplicate team_id: ${team_id}`);
      }
      if (nextState.activeTokens.has(token)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate active token');
      }
      if (!nextState.usedTokens.has(token)) {
        throw new HttpError(422, 'validation_failed', 'Active team token missing from used_tokens');
      }
      nextState.teams.set(team_id, { team_id, token });
      nextState.activeTokens.set(token, {
        type: 'team',
        team_id,
        callerId: `team:${team_id}`,
      });
    }

    // releases
    if (!Array.isArray(raw.releases)) {
      throw new HttpError(422, 'validation_failed', 'releases must be an array');
    }
    for (const r of raw.releases) {
      let ecosystem;
      let requires = [];
      let seq = 0;
      if (isStage1) {
        assertExactKeys(r, ['package', 'version', 'day']);
        ecosystem = 'plain';
      } else if (isStage2) {
        assertExactKeys(r, ['ecosystem', 'package', 'version', 'day']);
        ecosystem = validateEcosystem(r.ecosystem, 'releases[].ecosystem');
      } else if (isStage3) {
        assertExactKeys(r, ['ecosystem', 'package', 'version', 'day', 'requires']);
        ecosystem = validateEcosystem(r.ecosystem, 'releases[].ecosystem');
      } else {
        assertExactKeys(r, ['ecosystem', 'package', 'version', 'day', 'seq', 'requires']);
        ecosystem = validateEcosystem(r.ecosystem, 'releases[].ecosystem');
        seq = validateInt(r.seq, 0, nextState.nextSeq - 1, 'releases[].seq');
      }
      const pkg = validatePackageName(r.package, 'releases[].package');
      const { version, parsed } = validateVersion(ecosystem, r.version, 'releases[].version');
      const day = validateDay(r.day, 'releases[].day');
      if (day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'release.day exceeds highest_day');
      }
      if (isStage3 || isStage4) {
        requires = validateRequires(ecosystem, pkg, r.requires);
      }
      const pKey = pkgKey(ecosystem, pkg);
      let relMap = nextState.releasesByPkg.get(pKey);
      if (!relMap) {
        relMap = new Map();
        nextState.releasesByPkg.set(pKey, relMap);
      }
      if (relMap.has(parsed.orderKey)) {
        throw new HttpError(422, 'validation_failed', `Duplicate release ${ecosystem} ${pkg}@${version}`);
      }
      relMap.set(parsed.orderKey, {
        ecosystem,
        package: pkg,
        version,
        parsed,
        orderKey: parsed.orderKey,
        day,
        seq,
        yanked: false,
        yanked_day: null,
        requires,
      });
    }

    // yanks (Stage 2/3/4)
    if (isStage2 || isStage3 || isStage4) {
      if (!Array.isArray(raw.yanks)) {
        throw new HttpError(422, 'validation_failed', 'yanks must be an array');
      }
      for (const y of raw.yanks) {
        assertExactKeys(y, ['ecosystem', 'package', 'version', 'day']);
        const ecosystem = validateEcosystem(y.ecosystem, 'yanks[].ecosystem');
        const pkg = validatePackageName(y.package, 'yanks[].package');
        const { version, parsed } = validateVersion(ecosystem, y.version, 'yanks[].version');
        const day = validateDay(y.day, 'yanks[].day');
        if (day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'yank.day exceeds highest_day');
        }
        const relMap = nextState.releasesByPkg.get(pkgKey(ecosystem, pkg));
        const rel = relMap ? relMap.get(parsed.orderKey) : null;
        if (!rel || rel.version !== version) {
          throw new HttpError(422, 'validation_failed', 'Yank references unknown release');
        }
        if (rel.yanked) {
          throw new HttpError(422, 'validation_failed', 'Duplicate yank');
        }
        if (day < rel.day) {
          throw new HttpError(422, 'validation_failed', 'yank.day earlier than release.day');
        }
        rel.yanked = true;
        rel.yanked_day = day;
      }
    }

    const parseValidatedPkgMap = (rawPkgs, allowStage1Shape, contextLabel) => {
      if (!Array.isArray(rawPkgs)) {
        throw new HttpError(422, 'validation_failed', `${contextLabel} must be an array`);
      }
      const map = new Map();
      for (const p of rawPkgs) {
        let ecosystem;
        if (allowStage1Shape) {
          assertExactKeys(p, ['package', 'version']);
          ecosystem = 'plain';
        } else {
          assertExactKeys(p, ['ecosystem', 'package', 'version']);
          ecosystem = validateEcosystem(p.ecosystem, `${contextLabel}[].ecosystem`);
        }
        const pkg = validatePackageName(p.package, `${contextLabel}[].package`);
        const { version, parsed } = validateVersion(ecosystem, p.version, `${contextLabel}[].version`);
        const pKey = pkgKey(ecosystem, pkg);
        if (map.has(pKey)) {
          throw new HttpError(422, 'validation_failed', `Duplicate package ${ecosystem} ${pkg}`);
        }
        const relMap = nextState.releasesByPkg.get(pKey);
        const rel = relMap ? relMap.get(parsed.orderKey) : null;
        if (!rel) {
          throw new HttpError(
            422,
            'validation_failed',
            `Deployment runs unknown release ${ecosystem} ${pkg}@${version}`
          );
        }
        map.set(pKey, { ecosystem, package: pkg, version, parsed });
      }
      return map;
    };

    // deployments
    if (!Array.isArray(raw.deployments)) {
      throw new HttpError(422, 'validation_failed', 'deployments must be an array');
    }
    for (const d of raw.deployments) {
      if (isStage4) {
        assertExactKeys(d, [
          'deployment_id',
          'team_id',
          'criticality',
          'windows',
          'packages',
          'last_scan_day',
          'crit_changes',
          'win_changes',
          'scans',
        ]);
      } else if (isStage3) {
        assertExactKeys(d, [
          'deployment_id',
          'team_id',
          'criticality',
          'windows',
          'packages',
          'last_scan_day',
          'crit_history',
          'win_history',
          'scan_history',
        ]);
      } else {
        assertExactKeys(d, [
          'deployment_id',
          'team_id',
          'criticality',
          'windows',
          'packages',
          'last_scan_day',
        ]);
      }

      const deployment_id = validateId(d.deployment_id, 'deployments[].deployment_id');
      const team_id = validateId(d.team_id, 'deployments[].team_id');
      if (nextState.deployments.has(deployment_id)) {
        throw new HttpError(422, 'validation_failed', `Duplicate deployment_id: ${deployment_id}`);
      }
      if (!nextState.teams.has(team_id)) {
        throw new HttpError(422, 'validation_failed', `Unknown team_id on deployment: ${team_id}`);
      }
      const criticality = validateInt(d.criticality, 1, 5, 'deployments[].criticality');
      const windows = validateWindows(d.windows);
      let last_scan_day = null;
      if (d.last_scan_day !== null) {
        last_scan_day = validateDay(d.last_scan_day, 'deployments[].last_scan_day');
        if (last_scan_day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'last_scan_day exceeds highest_day');
        }
      }
      const pkgMap = parseValidatedPkgMap(d.packages, isStage1, 'deployments[].packages');
      if (last_scan_day === null && pkgMap.size > 0) {
        throw new HttpError(422, 'validation_failed', 'packages present without last_scan_day');
      }

      let critChanges = [];
      let winChanges = [];
      let scans = [];
      const everPackages = new Set(pkgMap.keys());

      if (isStage4) {
        if (!Array.isArray(d.crit_changes) || d.crit_changes.length === 0) {
          throw new HttpError(422, 'validation_failed', 'crit_changes must be a non-empty array');
        }
        for (const c of d.crit_changes) {
          assertExactKeys(c, ['day', 'seq', 'criticality']);
          const cDay = validateDay(c.day, 'crit_changes[].day');
          const cSeq = validateInt(c.seq, 0, nextState.nextSeq - 1, 'crit_changes[].seq');
          const cVal = validateInt(c.criticality, 1, 5, 'crit_changes[].criticality');
          if (cDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'crit_changes day exceeds highest_day');
          }
          critChanges.push({ seq: cSeq, day: cDay, value: cVal });
        }
        critChanges.sort((a, b) => cmpMoment(a.day, a.seq, b.day, b.seq));

        if (!Array.isArray(d.win_changes) || d.win_changes.length === 0) {
          throw new HttpError(422, 'validation_failed', 'win_changes must be a non-empty array');
        }
        for (const w of d.win_changes) {
          assertExactKeys(w, ['day', 'seq', 'windows']);
          const wDay = validateDay(w.day, 'win_changes[].day');
          const wSeq = validateInt(w.seq, 0, nextState.nextSeq - 1, 'win_changes[].seq');
          const wVal = validateWindows(w.windows);
          if (wDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'win_changes day exceeds highest_day');
          }
          winChanges.push({ seq: wSeq, day: wDay, value: wVal });
        }
        winChanges.sort((a, b) => cmpMoment(a.day, a.seq, b.day, b.seq));

        if (!Array.isArray(d.scans)) {
          throw new HttpError(422, 'validation_failed', 'scans must be an array');
        }
        for (const sc of d.scans) {
          assertExactKeys(sc, ['day', 'seq', 'packages']);
          const sDay = validateDay(sc.day, 'scans[].day');
          const sSeq = validateInt(sc.seq, 0, nextState.nextSeq - 1, 'scans[].seq');
          if (sDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'scan day exceeds highest_day');
          }
          const sMap = parseValidatedPkgMap(sc.packages, false, 'scans[].packages');
          for (const pKey of sMap.keys()) everPackages.add(pKey);
          insertScanSorted(scans, { seq: sSeq, day: sDay, packages: sMap });
        }
      } else if (isStage3) {
        if (!Array.isArray(d.crit_history) || d.crit_history.length === 0) {
          throw new HttpError(422, 'validation_failed', 'crit_history must be a non-empty array');
        }
        let prevDay = -1;
        for (const h of d.crit_history) {
          assertExactKeys(h, ['day', 'criticality']);
          const hDay = validateDay(h.day, 'crit_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid crit_history day ordering');
          }
          const hCrit = validateInt(h.criticality, 1, 5, 'crit_history[].criticality');
          critChanges.push({ seq: 0, day: hDay, value: hCrit });
          prevDay = hDay;
        }
        if (critChanges[critChanges.length - 1].value !== criticality) {
          throw new HttpError(422, 'validation_failed', 'crit_history does not match current criticality');
        }

        if (!Array.isArray(d.win_history) || d.win_history.length === 0) {
          throw new HttpError(422, 'validation_failed', 'win_history must be a non-empty array');
        }
        prevDay = -1;
        for (const h of d.win_history) {
          assertExactKeys(h, ['day', 'windows']);
          const hDay = validateDay(h.day, 'win_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid win_history day ordering');
          }
          const hWin = validateWindows(h.windows);
          winChanges.push({ seq: 0, day: hDay, value: hWin });
          prevDay = hDay;
        }
        if (canonicalJson(winChanges[winChanges.length - 1].value) !== canonicalJson(windows)) {
          throw new HttpError(422, 'validation_failed', 'win_history does not match current windows');
        }

        if (!Array.isArray(d.scan_history)) {
          throw new HttpError(422, 'validation_failed', 'scan_history must be an array');
        }
        prevDay = -1;
        for (const h of d.scan_history) {
          assertExactKeys(h, ['day', 'packages']);
          const hDay = validateDay(h.day, 'scan_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid scan_history day ordering');
          }
          const hMap = parseValidatedPkgMap(h.packages, false, 'scan_history[].packages');
          for (const pKey of hMap.keys()) everPackages.add(pKey);
          scans.push({ seq: 0, day: hDay, packages: hMap });
          prevDay = hDay;
        }
        if (last_scan_day === null && scans.length > 0) {
          throw new HttpError(422, 'validation_failed', 'scan_history present without last_scan_day');
        }
        if (last_scan_day !== null && (scans.length === 0 || scans[scans.length - 1].day !== last_scan_day)) {
          throw new HttpError(422, 'validation_failed', 'scan_history does not match last_scan_day');
        }
      } else {
        // Stage 1 / 2 takeover
        critChanges = [{ seq: 0, day: 0, value: criticality }];
        winChanges = [{ seq: 0, day: 0, value: [...windows] }];
        scans = last_scan_day !== null ? [{ seq: 0, day: last_scan_day, packages: pkgMap }] : [];
      }

      nextState.deployments.set(deployment_id, {
        deployment_id,
        team_id,
        criticality,
        windows,
        packages: pkgMap,
        last_scan_day,
        critChanges,
        winChanges,
        scans,
        everPackages,
      });
    }

    // freezes (Stage 2/3/4)
    if (isStage2 || isStage3 || isStage4) {
      if (!Array.isArray(raw.freezes)) {
        throw new HttpError(422, 'validation_failed', 'freezes must be an array');
      }
      for (const f of raw.freezes) {
        let seq = 0;
        if (isStage4) {
          assertExactKeys(f, ['deployment_id', 'from', 'until', 'day', 'seq']);
          seq = validateInt(f.seq, 0, nextState.nextSeq - 1, 'freezes[].seq');
        } else {
          assertExactKeys(f, ['deployment_id', 'from', 'until', 'day']);
        }
        const deployment_id = validateId(f.deployment_id, 'freezes[].deployment_id');
        if (!nextState.deployments.has(deployment_id)) {
          throw new HttpError(422, 'validation_failed', 'Freeze references unknown deployment');
        }
        const day = validateDay(f.day, 'freezes[].day');
        const from = validateDay(f.from, 'freezes[].from');
        const until = validateDay(f.until, 'freezes[].until');
        if (day > nextState.highest_day || from < day || until < from) {
          throw new HttpError(422, 'validation_failed', 'Invalid freeze days');
        }
        const freeze = { deployment_id, from, until, day, seq };
        nextState.freezes.push(freeze);
        let list = nextState.freezesByDep.get(deployment_id);
        if (!list) {
          list = [];
          nextState.freezesByDep.set(deployment_id, list);
        }
        list.push(freeze);
      }
    }

    // advisories
    if (!Array.isArray(raw.advisories)) {
      throw new HttpError(422, 'validation_failed', 'advisories must be an array');
    }
    for (const a of raw.advisories) {
      let adv;
      if (isStage4) {
        assertExactKeys(a, [
          'advisory_id',
          'ecosystem',
          'package',
          'initial_ranges',
          'initial_severity',
          'ranges',
          'severity',
          'likelihood',
          'published_day',
          'published_seq',
          'exploited_day',
          'exploited_seq',
          'amended_day',
          'withdrawn_day',
          'withdrawn_seq',
          'amendments',
        ]);
        const advisory_id = validateId(a.advisory_id, 'advisories[].advisory_id');
        if (nextState.advisories.has(advisory_id)) {
          throw new HttpError(422, 'validation_failed', `Duplicate advisory_id: ${advisory_id}`);
        }
        const ecosystem = validateEcosystem(a.ecosystem, 'advisories[].ecosystem');
        const pkg = validatePackageName(a.package, 'advisories[].package');
        const initialRanges = validateRanges(ecosystem, a.initial_ranges);
        const initialSeverity = validateInt(a.initial_severity, 0, 100, 'advisories[].initial_severity');
        const ranges = validateRanges(ecosystem, a.ranges);
        const severity = validateInt(a.severity, 0, 100, 'advisories[].severity');
        const likelihood = validateInt(a.likelihood, 0, 1000, 'advisories[].likelihood');
        const published_day = validateDay(a.published_day, 'advisories[].published_day');
        const published_seq = validateInt(a.published_seq, 0, nextState.nextSeq - 1, 'advisories[].published_seq');
        if (published_day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'published_day exceeds highest_day');
        }
        let exploited_day = null;
        let exploited_seq = null;
        if (a.exploited_day !== null) {
          exploited_day = validateDay(a.exploited_day, 'advisories[].exploited_day');
          exploited_seq = validateInt(a.exploited_seq, 0, nextState.nextSeq - 1, 'advisories[].exploited_seq');
          if (exploited_day < published_day || exploited_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid exploited_day');
          }
        } else if (a.exploited_seq !== null) {
          throw new HttpError(422, 'validation_failed', 'exploited_seq set without exploited_day');
        }
        let amended_day = null;
        if (a.amended_day !== null) {
          amended_day = validateDay(a.amended_day, 'advisories[].amended_day');
          if (amended_day < published_day || amended_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid amended_day');
          }
        }
        let withdrawn_day = null;
        let withdrawn_seq = null;
        if (a.withdrawn_day !== null) {
          withdrawn_day = validateDay(a.withdrawn_day, 'advisories[].withdrawn_day');
          withdrawn_seq = validateInt(a.withdrawn_seq, 1, nextState.nextSeq - 1, 'advisories[].withdrawn_seq');
          if (withdrawn_day < published_day || withdrawn_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid withdrawn_day');
          }
        } else if (a.withdrawn_seq !== null) {
          throw new HttpError(422, 'validation_failed', 'withdrawn_seq set without withdrawn_day');
        }
        if (!Array.isArray(a.amendments)) {
          throw new HttpError(422, 'validation_failed', 'amendments must be an array');
        }
        const amendments = [];
        for (const am of a.amendments) {
          assertExactKeys(am, ['seq', 'day', 'ranges', 'severity']);
          const amSeq = validateInt(am.seq, 1, nextState.nextSeq - 1, 'amendments[].seq');
          const amDay = validateDay(am.day, 'amendments[].day');
          const amRanges = validateRanges(ecosystem, am.ranges);
          const amSev = validateInt(am.severity, 0, 100, 'amendments[].severity');
          if (amDay < published_day || amDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid amendment day');
          }
          amendments.push({ seq: amSeq, day: amDay, ranges: amRanges, severity: amSev });
        }
        amendments.sort((x, y) => cmpMoment(x.day, x.seq, y.day, y.seq));
        adv = {
          advisory_id,
          ecosystem,
          package: pkg,
          initialRanges,
          initialSeverity,
          ranges,
          severity,
          likelihood,
          published_day,
          published_seq,
          exploited_day,
          exploited_seq,
          amended_day,
          withdrawn_day,
          withdrawn_seq,
          amendments,
        };
      } else {
        let ecosystem;
        if (isStage1) {
          assertExactKeys(a, [
            'advisory_id',
            'package',
            'ranges',
            'severity',
            'likelihood',
            'published_day',
            'exploited_day',
          ]);
          ecosystem = 'plain';
        } else {
          assertExactKeys(a, [
            'advisory_id',
            'ecosystem',
            'package',
            'ranges',
            'severity',
            'likelihood',
            'published_day',
            'exploited_day',
          ]);
          ecosystem = validateEcosystem(a.ecosystem, 'advisories[].ecosystem');
        }
        const advisory_id = validateId(a.advisory_id, 'advisories[].advisory_id');
        if (nextState.advisories.has(advisory_id)) {
          throw new HttpError(422, 'validation_failed', `Duplicate advisory_id: ${advisory_id}`);
        }
        const pkg = validatePackageName(a.package, 'advisories[].package');
        const ranges = validateRanges(ecosystem, a.ranges);
        const severity = validateInt(a.severity, 0, 100, 'advisories[].severity');
        const likelihood = validateInt(a.likelihood, 0, 1000, 'advisories[].likelihood');
        const published_day = validateDay(a.published_day, 'advisories[].published_day');
        if (published_day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'published_day exceeds highest_day');
        }
        let exploited_day = null;
        if (a.exploited_day !== null) {
          exploited_day = validateDay(a.exploited_day, 'advisories[].exploited_day');
          if (exploited_day < published_day || exploited_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid exploited_day');
          }
        }
        adv = {
          advisory_id,
          ecosystem,
          package: pkg,
          initialRanges: ranges,
          initialSeverity: severity,
          ranges,
          severity,
          likelihood,
          published_day,
          published_seq: 0,
          exploited_day,
          exploited_seq: exploited_day !== null ? 0 : null,
          amended_day: null,
          withdrawn_day: null,
          withdrawn_seq: null,
          amendments: [],
        };
      }

      nextState.advisories.set(adv.advisory_id, adv);
      const pKey = pkgKey(adv.ecosystem, adv.package);
      let list = nextState.advisoriesByPkg.get(pKey);
      if (!list) {
        list = [];
        nextState.advisoriesByPkg.set(pKey, list);
      }
      list.push(adv);
    }

    // acceptances (Stage 4 only)
    if (isStage4) {
      if (!Array.isArray(raw.acceptances)) {
        throw new HttpError(422, 'validation_failed', 'acceptances must be an array');
      }
      for (const ac of raw.acceptances) {
        assertExactKeys(ac, ['seq', 'deployment_id', 'advisory_id', 'from', 'until']);
        const seq = validateInt(ac.seq, 1, nextState.nextSeq - 1, 'acceptances[].seq');
        const deployment_id = validateId(ac.deployment_id, 'acceptances[].deployment_id');
        const advisory_id = validateId(ac.advisory_id, 'acceptances[].advisory_id');
        if (!nextState.deployments.has(deployment_id) || !nextState.advisories.has(advisory_id)) {
          throw new HttpError(422, 'validation_failed', 'Acceptance references unknown deployment or advisory');
        }
        const from = validateDay(ac.from, 'acceptances[].from');
        const until = validateDay(ac.until, 'acceptances[].until');
        if (from > nextState.highest_day || until < from) {
          throw new HttpError(422, 'validation_failed', 'Invalid acceptance days');
        }
        const acc = { seq, deployment_id, advisory_id, from, until };
        nextState.acceptances.push(acc);
        const k = expMapKey(deployment_id, advisory_id);
        let list = nextState.acceptancesByPair.get(k);
        if (!list) {
          list = [];
          nextState.acceptancesByPair.set(k, list);
        }
        list.push(acc);
      }
    }

    // exposures
    if (!Array.isArray(raw.exposures)) {
      throw new HttpError(422, 'validation_failed', 'exposures must be an array');
    }
    for (const e of raw.exposures) {
      assertExactKeys(e, ['deployment_id', 'advisory_id', 'opened_day', 'fix_by']);
      const deployment_id = validateId(e.deployment_id, 'exposures[].deployment_id');
      const advisory_id = validateId(e.advisory_id, 'exposures[].advisory_id');
      if (!nextState.deployments.has(deployment_id) || !nextState.advisories.has(advisory_id)) {
        throw new HttpError(422, 'validation_failed', 'Exposure references unknown deployment or advisory');
      }
      const opened_day = validateDay(e.opened_day, 'exposures[].opened_day');
      const fix_by = validateDay(e.fix_by, 'exposures[].fix_by');
      if (opened_day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'opened_day exceeds highest_day');
      }
      const adv = nextState.advisories.get(advisory_id);
      if (fix_by !== opened_day + slaDaysForSeverity(adv.severity)) {
        throw new HttpError(422, 'validation_failed', 'Exposure fix_by does not match severity SLA');
      }
      const key = expMapKey(deployment_id, advisory_id);
      if (nextState.exposures.has(key)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate exposure');
      }
      nextState.exposures.set(key, { deployment_id, advisory_id, opened_day, fix_by });
      if (!isStage4) {
        // Seed Stage 1/2/3 open baseline at (day = imported_highest_day, seq = 0)
        nextState.importedOpenBaseline.set(key, opened_day);
      }
    }

    // imported_exposure_history & imported_open_baseline
    if (isStage3) {
      if (!Array.isArray(raw.exposure_history)) {
        throw new HttpError(422, 'validation_failed', 'exposure_history must be an array');
      }
      const seenHistIds = new Set();
      for (const h of raw.exposure_history) {
        assertExactKeys(h, ['id', 'deployment_id', 'advisory_id', 'opened_day', 'fix_by', 'closed_day']);
        const id = validateInt(h.id, 1, Number.MAX_SAFE_INTEGER, 'exposure_history[].id');
        if (seenHistIds.has(id)) {
          throw new HttpError(422, 'validation_failed', 'Duplicate exposure_history id');
        }
        seenHistIds.add(id);
        const deployment_id = validateId(h.deployment_id, 'exposure_history[].deployment_id');
        const advisory_id = validateId(h.advisory_id, 'exposure_history[].advisory_id');
        if (!nextState.deployments.has(deployment_id) || !nextState.advisories.has(advisory_id)) {
          throw new HttpError(422, 'validation_failed', 'exposure_history references unknown deployment or advisory');
        }
        const opened_day = validateDay(h.opened_day, 'exposure_history[].opened_day');
        const fix_by = validateDay(h.fix_by, 'exposure_history[].fix_by');
        let closed_day = null;
        if (h.closed_day !== null) {
          closed_day = validateDay(h.closed_day, 'exposure_history[].closed_day');
          if (closed_day < opened_day || closed_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid exposure_history closed_day');
          }
        }
        nextState.importedExposureHistory.push({
          id,
          deployment_id,
          advisory_id,
          opened_day,
          fix_by,
          closed_day,
        });
      }
    } else if (isStage4) {
      if (!Array.isArray(raw.imported_exposure_history)) {
        throw new HttpError(422, 'validation_failed', 'imported_exposure_history must be an array');
      }
      const seenHistIds = new Set();
      for (const h of raw.imported_exposure_history) {
        assertExactKeys(h, ['id', 'deployment_id', 'advisory_id', 'opened_day', 'fix_by', 'closed_day']);
        const id = validateInt(h.id, 1, Number.MAX_SAFE_INTEGER, 'imported_exposure_history[].id');
        if (seenHistIds.has(id)) {
          throw new HttpError(422, 'validation_failed', 'Duplicate imported_exposure_history id');
        }
        seenHistIds.add(id);
        const deployment_id = validateId(h.deployment_id, 'imported_exposure_history[].deployment_id');
        const advisory_id = validateId(h.advisory_id, 'imported_exposure_history[].advisory_id');
        const opened_day = validateDay(h.opened_day, 'imported_exposure_history[].opened_day');
        const fix_by = validateDay(h.fix_by, 'imported_exposure_history[].fix_by');
        const closed_day =
          h.closed_day === null
            ? null
            : validateDay(h.closed_day, 'imported_exposure_history[].closed_day');
        nextState.importedExposureHistory.push({
          id,
          deployment_id,
          advisory_id,
          opened_day,
          fix_by,
          closed_day,
        });
      }

      if (!Array.isArray(raw.imported_open_baseline)) {
        throw new HttpError(422, 'validation_failed', 'imported_open_baseline must be an array');
      }
      for (const b of raw.imported_open_baseline) {
        assertExactKeys(b, ['deployment_id', 'advisory_id', 'opened_day']);
        const deployment_id = validateId(b.deployment_id, 'imported_open_baseline[].deployment_id');
        const advisory_id = validateId(b.advisory_id, 'imported_open_baseline[].advisory_id');
        const opened_day = validateDay(b.opened_day, 'imported_open_baseline[].opened_day');
        nextState.importedOpenBaseline.set(expMapKey(deployment_id, advisory_id), opened_day);
      }
    }

    // plans
    if (!Array.isArray(raw.plans)) {
      throw new HttpError(422, 'validation_failed', 'plans must be an array');
    }
    for (const p of raw.plans) {
      assertExactKeys(p, ['day', 'slots', 'upgrades']);
      const day = validateDay(p.day, 'plans[].day');
      if (day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'plan.day exceeds highest_day');
      }
      if (nextState.plans.has(day)) {
        throw new HttpError(422, 'validation_failed', `Duplicate plan for day ${day}`);
      }
      const slots = validateInt(p.slots, 0, 1000, 'plans[].slots');
      if (!Array.isArray(p.upgrades)) {
        throw new HttpError(422, 'validation_failed', 'plan.upgrades must be an array');
      }
      const upgrades = [];
      for (const u of p.upgrades) {
        let ecosystem;
        if (isStage1) {
          assertExactKeys(u, ['deployment_id', 'package', 'version']);
          ecosystem = 'plain';
        } else {
          assertExactKeys(u, ['deployment_id', 'ecosystem', 'package', 'version']);
          ecosystem = validateEcosystem(u.ecosystem, 'plans[].upgrades[].ecosystem');
        }
        const deployment_id = validateId(u.deployment_id, 'plans[].upgrades[].deployment_id');
        const pkg = validatePackageName(u.package, 'plans[].upgrades[].package');
        const { version } = validateVersion(ecosystem, u.version, 'plans[].upgrades[].version');
        upgrades.push({ deployment_id, ecosystem, package: pkg, version });
      }
      nextState.plans.set(day, { day, slots, upgrades });
    }

    // idempotency (preserve verbatim!)
    if (!Array.isArray(raw.idempotency)) {
      throw new HttpError(422, 'validation_failed', 'idempotency must be an array');
    }
    for (const r of raw.idempotency) {
      assertExactKeys(r, ['caller', 'key', 'request_hash', 'status', 'response']);
      if (typeof r.caller !== 'string' || r.caller.length === 0) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency caller');
      }
      if (typeof r.key !== 'string' || r.key.length === 0 || r.key.length > 200) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency key');
      }
      if (typeof r.request_hash !== 'string' || !HEX64_RE.test(r.request_hash)) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency request_hash');
      }
      const status = validateInt(r.status, 200, 599, 'idempotency[].status');
      const k = idemMapKey(r.caller, r.key);
      if (nextState.idempotency.has(k)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate idempotency entry');
      }
      nextState.idempotency.set(k, {
        caller: r.caller,
        key: r.key,
        request_hash: r.request_hash,
        status,
        response: r.response,
      });
    }

    // Atomic SQLite write
    this._runInTx(() => {
      this._clearAllTablesInTx();
      this.stmts.setMeta.run('highest_day', String(nextState.highest_day));
      this.stmts.setMeta.run('min_as_of_day', String(nextState.min_as_of_day));
      this.stmts.setMeta.run('min_known_day', String(nextState.min_known_day));
      this.stmts.setMeta.run('min_scan_day', String(nextState.min_scan_day));
      this.stmts.setMeta.run('next_seq', String(nextState.nextSeq));
      this.stmts.setMeta.run(
        'imported_highest_day',
        nextState.imported_highest_day === null ? '' : String(nextState.imported_highest_day)
      );
      for (const m of nextState.dayMilestones) {
        this.stmts.insertDayMilestone.run(m.day, m.seq);
      }
      if (allStr) {
        this.stmts.upsertRoleToken.run('feed', nextState.roleTokens.feed);
        this.stmts.upsertRoleToken.run('scanner', nextState.roleTokens.scanner);
        this.stmts.upsertRoleToken.run('ops', nextState.roleTokens.ops);
      }
      for (const tok of nextState.usedTokens) {
        this.stmts.insertUsedToken.run(tok);
      }
      for (const t of nextState.teams.values()) {
        this.stmts.upsertTeam.run(t.team_id, t.token);
      }
      for (const dep of nextState.deployments.values()) {
        this.stmts.upsertDeployment.run(
          dep.deployment_id,
          dep.team_id,
          dep.criticality,
          JSON.stringify(dep.windows),
          dep.last_scan_day
        );
        for (const p of dep.packages.values()) {
          this.stmts.insertDepPackage.run(dep.deployment_id, p.ecosystem, p.package, p.version);
        }
        for (const c of dep.critChanges) {
          this.stmts.insertCritChange.run(dep.deployment_id, c.day, c.seq, c.value);
        }
        for (const w of dep.winChanges) {
          this.stmts.insertWinChange.run(dep.deployment_id, w.day, w.seq, JSON.stringify(w.value));
        }
        for (const sc of dep.scans) {
          this.stmts.insertScan.run(
            dep.deployment_id,
            sc.day,
            sc.seq,
            JSON.stringify(formatPackagesArray(sc.packages))
          );
        }
      }
      for (const relMap of nextState.releasesByPkg.values()) {
        for (const rel of relMap.values()) {
          this.stmts.insertRelease.run(
            rel.ecosystem,
            rel.package,
            rel.orderKey,
            rel.version,
            rel.day,
            rel.seq,
            rel.yanked_day,
            JSON.stringify(formatRequires(rel.requires))
          );
        }
      }
      for (const f of nextState.freezes) {
        this.stmts.insertFreeze.run(f.deployment_id, f.from, f.until, f.day, f.seq);
      }
      for (const adv of nextState.advisories.values()) {
        this.stmts.insertAdvisory.run(
          adv.advisory_id,
          adv.ecosystem,
          adv.package,
          JSON.stringify(formatRanges(adv.initialRanges)),
          adv.initialSeverity,
          JSON.stringify(formatRanges(adv.ranges)),
          adv.severity,
          adv.likelihood,
          adv.published_day,
          adv.published_seq,
          adv.exploited_day,
          adv.exploited_seq,
          adv.amended_day,
          adv.withdrawn_day,
          adv.withdrawn_seq
        );
        for (const am of adv.amendments) {
          this.stmts.insertAmendment.run(
            am.seq,
            adv.advisory_id,
            am.day,
            JSON.stringify(formatRanges(am.ranges)),
            am.severity
          );
        }
      }
      for (const ac of nextState.acceptances) {
        this.stmts.insertAcceptance.run(ac.seq, ac.deployment_id, ac.advisory_id, ac.from, ac.until);
      }
      for (const exp of nextState.exposures.values()) {
        this.stmts.upsertExposure.run(
          exp.deployment_id,
          exp.advisory_id,
          exp.opened_day,
          exp.fix_by
        );
      }
      for (const h of nextState.importedExposureHistory) {
        this.stmts.insertImportedHistory.run(
          h.id,
          h.deployment_id,
          h.advisory_id,
          h.opened_day,
          h.fix_by,
          h.closed_day
        );
      }
      for (const [k, openedDay] of nextState.importedOpenBaseline.entries()) {
        const [depId, advId] = k.split('\0');
        this.stmts.insertImportedBaseline.run(depId, advId, openedDay);
      }
      for (const p of nextState.plans.values()) {
        this.stmts.insertPlan.run(p.day, p.slots, JSON.stringify(p.upgrades));
      }
      for (const r of nextState.idempotency.values()) {
        this.stmts.insertIdem.run(
          r.caller,
          r.key,
          r.request_hash,
          r.status,
          JSON.stringify(r.response)
        );
      }
    });

    this.state = nextState;
  }
}
