import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { computeViaMap, pkgKey } from './graph.js';
import { computeOptimizedPlan, countPlanSlots } from './planner.js';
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
export const EXPORT_FORMAT = EXPORT_FORMAT_STAGE3;

function expMapKey(depId, advId) {
  return `${depId}\0${advId}`;
}

function idemMapKey(caller, key) {
  return `${caller}\0${key}`;
}

function lookupHistoryAt(list, targetDay) {
  let lo = 0;
  let hi = list.length - 1;
  let ans = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid].day <= targetDay) {
      ans = list[mid];
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return ans;
}

function upsertHistoryEntry(list, day, value) {
  if (list.length > 0 && list[list.length - 1].day === day) {
    list[list.length - 1] = { day, value };
  } else {
    list.push({ day, value });
  }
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

function createEmptyState() {
  return {
    highest_day: 0,
    min_as_of_day: 0,
    nextExposureHistId: 1,
    roleTokens: {
      feed: null,
      scanner: null,
      ops: null,
    },
    activeTokens: new Map(), // token -> { type: 'feed'|'scanner'|'ops'|'team', callerId, team_id? }
    usedTokens: new Set(),
    teams: new Map(), // team_id -> { team_id, token }
    deployments: new Map(), // deployment_id -> { deployment_id, team_id, criticality, windows, packages: Map, last_scan_day, critHistory: [{day, value}], winHistory: [{day, value}], scanHistory: [{day, value: Map}] }
    releasesByPkg: new Map(), // pkgKey -> Map<orderKey, { ecosystem, package, version, parsed, orderKey, day, yanked, yanked_day, requires }>
    freezes: [], // Array<{ deployment_id, from, until, day }>
    freezesByDep: new Map(), // deployment_id -> Array<{ deployment_id, from, until, day }>
    advisories: new Map(), // advisory_id -> { advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day }
    advisoriesByPkg: new Map(), // pkgKey -> Advisory[]
    exposures: new Map(), // `${depId}\0${advId}` -> { deployment_id, advisory_id, opened_day, fix_by, histId }
    exposureHistory: [], // Array<{ id, deployment_id, advisory_id, opened_day, fix_by, closed_day }>
    exposureHistoryById: new Map(), // id -> historyEntry
    plans: new Map(), // day -> { day, slots, upgrades: [{deployment_id, ecosystem, package, version}] }
    idempotency: new Map(), // `${caller}\0${key}` -> { caller, key, request_hash, status, response }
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

      CREATE TABLE IF NOT EXISTS deployment_crit_history (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        criticality INTEGER NOT NULL,
        PRIMARY KEY (deployment_id, day)
      );

      CREATE TABLE IF NOT EXISTS deployment_win_history (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        windows_json TEXT NOT NULL,
        PRIMARY KEY (deployment_id, day)
      );

      CREATE TABLE IF NOT EXISTS deployment_scan_history (
        deployment_id TEXT NOT NULL,
        day INTEGER NOT NULL,
        packages_json TEXT NOT NULL,
        PRIMARY KEY (deployment_id, day)
      );

      CREATE TABLE IF NOT EXISTS releases (
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        order_key TEXT NOT NULL,
        version TEXT NOT NULL,
        day INTEGER NOT NULL,
        yanked_day INTEGER,
        requires_json TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY (ecosystem, package, order_key)
      );

      CREATE TABLE IF NOT EXISTS freezes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        deployment_id TEXT NOT NULL,
        from_day INTEGER NOT NULL,
        until_day INTEGER NOT NULL,
        day INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS advisories (
        advisory_id TEXT PRIMARY KEY,
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        ranges_json TEXT NOT NULL,
        severity INTEGER NOT NULL,
        likelihood INTEGER NOT NULL,
        published_day INTEGER NOT NULL,
        exploited_day INTEGER
      );

      CREATE TABLE IF NOT EXISTS exposures (
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        opened_day INTEGER NOT NULL,
        fix_by INTEGER NOT NULL,
        hist_id INTEGER NOT NULL,
        PRIMARY KEY (deployment_id, advisory_id)
      );

      CREATE TABLE IF NOT EXISTS exposure_history (
        id INTEGER PRIMARY KEY,
        deployment_id TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        opened_day INTEGER NOT NULL,
        fix_by INTEGER NOT NULL,
        closed_day INTEGER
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

    const highRow = this.db.prepare("SELECT v FROM meta WHERE k = 'highest_day'").get();
    if (!highRow) {
      this.db.prepare("INSERT INTO meta (k, v) VALUES ('highest_day', '0')").run();
    }
    const minRow = this.db.prepare("SELECT v FROM meta WHERE k = 'min_as_of_day'").get();
    if (!minRow) {
      this.db.prepare("INSERT INTO meta (k, v) VALUES ('min_as_of_day', '0')").run();
    }
  }

  _prepareStatements() {
    this.stmts = {
      setMeta: this.db.prepare('INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)'),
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
      upsertCritHistory: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_crit_history (deployment_id, day, criticality) VALUES (?, ?, ?)'
      ),
      upsertWinHistory: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_win_history (deployment_id, day, windows_json) VALUES (?, ?, ?)'
      ),
      upsertScanHistory: this.db.prepare(
        'INSERT OR REPLACE INTO deployment_scan_history (deployment_id, day, packages_json) VALUES (?, ?, ?)'
      ),
      insertRelease: this.db.prepare(
        'INSERT INTO releases (ecosystem, package, order_key, version, day, yanked_day, requires_json) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ),
      setReleaseYanked: this.db.prepare(
        'UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND order_key = ?'
      ),
      insertFreeze: this.db.prepare(
        'INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)'
      ),
      insertAdvisory: this.db.prepare(
        'INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ),
      setAdvisoryExploited: this.db.prepare('UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?'),
      upsertExposure: this.db.prepare(
        'INSERT OR REPLACE INTO exposures (deployment_id, advisory_id, opened_day, fix_by, hist_id) VALUES (?, ?, ?, ?, ?)'
      ),
      deleteExposure: this.db.prepare(
        'DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?'
      ),
      insertExposureHistory: this.db.prepare(
        'INSERT INTO exposure_history (id, deployment_id, advisory_id, opened_day, fix_by, closed_day) VALUES (?, ?, ?, ?, ?, ?)'
      ),
      closeExposureHistory: this.db.prepare(
        'UPDATE exposure_history SET closed_day = ? WHERE id = ?'
      ),
      insertPlan: this.db.prepare('INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)'),
      insertIdem: this.db.prepare(
        'INSERT OR REPLACE INTO idempotency (caller, key, request_hash, status, response_json) VALUES (?, ?, ?, ?, ?)'
      ),
    };
  }

  _loadFromDb() {
    const s = createEmptyState();

    const highestRow = this.db.prepare("SELECT v FROM meta WHERE k = 'highest_day'").get();
    s.highest_day = highestRow ? Number(highestRow.v) : 0;
    const minRow = this.db.prepare("SELECT v FROM meta WHERE k = 'min_as_of_day'").get();
    s.min_as_of_day = minRow ? Number(minRow.v) : 0;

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
        critHistory: [],
        winHistory: [],
        scanHistory: [],
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, ecosystem, package, version FROM deployment_packages')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        const parsed = parseEcosystemVersion(row.ecosystem, row.version);
        dep.packages.set(pkgKey(row.ecosystem, row.package), {
          ecosystem: row.ecosystem,
          package: row.package,
          version: row.version,
          parsed,
        });
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, criticality FROM deployment_crit_history ORDER BY day ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        dep.critHistory.push({ day: Number(row.day), value: Number(row.criticality) });
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, windows_json FROM deployment_win_history ORDER BY day ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        dep.winHistory.push({ day: Number(row.day), value: JSON.parse(row.windows_json) });
      }
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, day, packages_json FROM deployment_scan_history ORDER BY day ASC')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        const rawPkgs = JSON.parse(row.packages_json);
        dep.scanHistory.push({ day: Number(row.day), value: buildPkgMapFromRawArray(rawPkgs) });
      }
    }

    for (const row of this.db
      .prepare('SELECT ecosystem, package, order_key, version, day, yanked_day, requires_json FROM releases')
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
        yanked: yankedDay !== null,
        yanked_day: yankedDay,
        requires: compiledReqs,
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id ASC')
      .all()) {
      const freeze = {
        deployment_id: row.deployment_id,
        from: Number(row.from_day),
        until: Number(row.until_day),
        day: Number(row.day),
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
        'SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories'
      )
      .all()) {
      const rawRanges = JSON.parse(row.ranges_json);
      const compiledRanges = rawRanges.map((r) => compileRange(row.ecosystem, r));
      const adv = {
        advisory_id: row.advisory_id,
        ecosystem: row.ecosystem,
        package: row.package,
        ranges: compiledRanges,
        severity: Number(row.severity),
        likelihood: Number(row.likelihood),
        published_day: Number(row.published_day),
        exploited_day: row.exploited_day === null ? null : Number(row.exploited_day),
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

    let maxHistId = 0;
    for (const row of this.db
      .prepare(
        'SELECT id, deployment_id, advisory_id, opened_day, fix_by, closed_day FROM exposure_history ORDER BY id ASC'
      )
      .all()) {
      const entry = {
        id: Number(row.id),
        deployment_id: row.deployment_id,
        advisory_id: row.advisory_id,
        opened_day: Number(row.opened_day),
        fix_by: Number(row.fix_by),
        closed_day: row.closed_day === null ? null : Number(row.closed_day),
      };
      if (entry.id > maxHistId) maxHistId = entry.id;
      s.exposureHistory.push(entry);
      s.exposureHistoryById.set(entry.id, entry);
    }
    s.nextExposureHistId = maxHistId + 1;

    for (const row of this.db
      .prepare('SELECT deployment_id, advisory_id, opened_day, fix_by, hist_id FROM exposures')
      .all()) {
      s.exposures.set(expMapKey(row.deployment_id, row.advisory_id), {
        deployment_id: row.deployment_id,
        advisory_id: row.advisory_id,
        opened_day: Number(row.opened_day),
        fix_by: Number(row.fix_by),
        histId: Number(row.hist_id),
      });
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
      DELETE FROM role_tokens;
      DELETE FROM used_tokens;
      DELETE FROM teams;
      DELETE FROM deployments;
      DELETE FROM deployment_packages;
      DELETE FROM deployment_crit_history;
      DELETE FROM deployment_win_history;
      DELETE FROM deployment_scan_history;
      DELETE FROM releases;
      DELETE FROM freezes;
      DELETE FROM advisories;
      DELETE FROM exposures;
      DELETE FROM exposure_history;
      DELETE FROM plans;
      DELETE FROM idempotency;
    `);
  }

  // ---- Read helpers ----

  getMinAsOfDay() {
    return this.state.min_as_of_day;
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
      ranges: adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })),
      severity: adv.severity,
      likelihood: adv.likelihood,
      published_day: adv.published_day,
      exploited_day: adv.exploited_day,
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
    const critEntry = lookupHistoryAt(dep.critHistory, targetDay);
    const winEntry = lookupHistoryAt(dep.winHistory, targetDay);
    const scanEntry = lookupHistoryAt(dep.scanHistory, targetDay);

    const criticality = critEntry ? critEntry.value : dep.criticality;
    const windows = winEntry ? [...winEntry.value] : [...dep.windows];
    const packages = scanEntry ? formatPackagesArray(scanEntry.value) : [];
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

  getExposures(caller, { deployment_id, ecosystem, limit, after, as_of = null }) {
    if (deployment_id !== null) {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }
    }

    const isHistorical = as_of !== null;
    const d = isHistorical ? as_of : this.state.highest_day;
    const list = [];

    if (!isHistorical) {
      for (const exp of this.state.exposures.values()) {
        if (deployment_id !== null && exp.deployment_id !== deployment_id) continue;
        const dep = this.state.deployments.get(exp.deployment_id);
        if (caller.type === 'team' && dep.team_id !== caller.team_id) continue;
        const adv = this.state.advisories.get(exp.advisory_id);
        if (ecosystem !== null && adv.ecosystem !== ecosystem) continue;
        if (after !== null) {
          const depCmp = cmpStr(exp.deployment_id, after.deployment_id);
          if (depCmp < 0) continue;
          if (depCmp === 0 && cmpStr(exp.advisory_id, after.advisory_id) <= 0) continue;
        }
        list.push(exp);
      }
    } else {
      for (let i = 0; i < this.state.exposureHistory.length; i++) {
        const exp = this.state.exposureHistory[i];
        if (exp.opened_day > d) continue;
        if (exp.closed_day !== null && exp.closed_day <= d) continue;
        if (deployment_id !== null && exp.deployment_id !== deployment_id) continue;
        const dep = this.state.deployments.get(exp.deployment_id);
        if (caller.type === 'team' && dep.team_id !== caller.team_id) continue;
        const adv = this.state.advisories.get(exp.advisory_id);
        if (ecosystem !== null && adv.ecosystem !== ecosystem) continue;
        if (after !== null) {
          const depCmp = cmpStr(exp.deployment_id, after.deployment_id);
          if (depCmp < 0) continue;
          if (depCmp === 0 && cmpStr(exp.advisory_id, after.advisory_id) <= 0) continue;
        }
        list.push(exp);
      }
    }

    list.sort(
      (a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id)
    );

    const has_more = list.length > limit;
    const slice = list.slice(0, limit);

    // Cache per-deployment packages map and `via` map for this request.
    const depPkgsCache = new Map();
    const depViaCache = new Map();

    const exposures = slice.map((exp) => {
      const dep = this.state.deployments.get(exp.deployment_id);
      const adv = this.state.advisories.get(exp.advisory_id);

      let pkgsMap = depPkgsCache.get(dep.deployment_id);
      if (pkgsMap === undefined) {
        if (!isHistorical) {
          pkgsMap = dep.packages;
        } else {
          const scanEntry = lookupHistoryAt(dep.scanHistory, d);
          pkgsMap = scanEntry ? scanEntry.value : new Map();
        }
        depPkgsCache.set(dep.deployment_id, pkgsMap);
      }

      let viaMap = depViaCache.get(dep.deployment_id);
      if (viaMap === undefined) {
        viaMap = computeViaMap(pkgsMap, this.state.releasesByPkg);
        depViaCache.set(dep.deployment_id, viaMap);
      }

      const pKey = pkgKey(adv.ecosystem, adv.package);
      const pkgInfo = pkgsMap.get(pKey);
      const via = viaMap.get(pKey) || [];

      return {
        deployment_id: exp.deployment_id,
        advisory_id: exp.advisory_id,
        ecosystem: adv.ecosystem,
        package: adv.package,
        version: pkgInfo.version,
        via,
        opened_day: exp.opened_day,
        fix_by: exp.fix_by,
        exploited: adv.exploited_day !== null && adv.exploited_day <= d,
        overdue: d > exp.fix_by,
      };
    });

    return { exposures, has_more };
  }

  getSummary(asOf = null) {
    const isHistorical = asOf !== null;
    const d = isHistorical ? asOf : this.state.highest_day;
    let open_exposures = 0;
    let overdue = 0;
    let exploited_open = 0;
    let riskBig = 0n;

    if (!isHistorical) {
      for (const exp of this.state.exposures.values()) {
        open_exposures++;
        const dep = this.state.deployments.get(exp.deployment_id);
        const adv = this.state.advisories.get(exp.advisory_id);
        const isExploited = adv.exploited_day !== null && adv.exploited_day <= d;
        const isOverdue = d > exp.fix_by;
        if (isExploited) exploited_open++;
        if (isOverdue) overdue++;
        riskBig +=
          BigInt(dep.criticality) *
          BigInt(adv.severity) *
          (isExploited ? 10n : 1n) *
          (isOverdue ? 5n : 1n);
      }
    } else {
      const critCache = new Map();
      for (let i = 0; i < this.state.exposureHistory.length; i++) {
        const exp = this.state.exposureHistory[i];
        if (exp.opened_day > d) continue;
        if (exp.closed_day !== null && exp.closed_day <= d) continue;
        open_exposures++;
        const dep = this.state.deployments.get(exp.deployment_id);
        let crit = critCache.get(dep.deployment_id);
        if (crit === undefined) {
          const entry = lookupHistoryAt(dep.critHistory, d);
          crit = entry ? entry.value : dep.criticality;
          critCache.set(dep.deployment_id, crit);
        }
        const adv = this.state.advisories.get(exp.advisory_id);
        const isExploited = adv.exploited_day !== null && adv.exploited_day <= d;
        const isOverdue = d > exp.fix_by;
        if (isExploited) exploited_open++;
        if (isOverdue) overdue++;
        riskBig +=
          BigInt(crit) *
          BigInt(adv.severity) *
          (isExploited ? 10n : 1n) *
          (isOverdue ? 5n : 1n);
      }
    }

    return {
      day: d,
      open_exposures,
      overdue,
      exploited_open,
      risk: Number(riskBig),
    };
  }

  // ---- Idempotency wrapper (Steps 5, 6, 7 + atomic SQLite commit) ----

  _executeIdempotent(callerId, key, requestHash, day, executor) {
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
    if (day < this.state.highest_day) {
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
    let outcome;
    try {
      outcome = executor();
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

    const nextHighestDay = Math.max(this.state.highest_day, day);
    const responseJson = JSON.stringify(outcome.body);

    this._runInTx(() => {
      outcome.writeDb();
      this.stmts.setMeta.run('highest_day', String(nextHighestDay));
      this.stmts.insertIdem.run(callerId, key, requestHash, outcome.status, responseJson);
    });

    // Apply in-memory updates ONLY after durable SQLite COMMIT.
    outcome.applyMemory();
    this.state.highest_day = nextHighestDay;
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
    nextState.highest_day = 0;
    nextState.min_as_of_day = 0;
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
        critHistory: [{ day: 0, value: d.criticality }],
        winHistory: [{ day: 0, value: [...d.windows] }],
        scanHistory: [],
      });
    }

    this._runInTx(() => {
      this._clearAllTablesInTx();
      this.stmts.setMeta.run('highest_day', '0');
      this.stmts.setMeta.run('min_as_of_day', '0');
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
        this.stmts.upsertCritHistory.run(d.deployment_id, 0, d.criticality);
        this.stmts.upsertWinHistory.run(d.deployment_id, 0, winJson);
      }
    });

    this.state = nextState;
  }

  rotateToken(caller, key, requestHash, spec) {
    return this._executeIdempotent(caller.callerId, key, requestHash, spec.day, () => {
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
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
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
            yanked: false,
            yanked_day: null,
            requires: requires || [],
          });
        },
      };
    });
  }

  yankRelease(caller, key, requestHash, { ecosystem, pkg, version, parsed, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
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
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }

      const freeze = { deployment_id, from, until, day };
      const responseBody = { freeze };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertFreeze.run(deployment_id, from, until, day);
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
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
      if (this.state.advisories.has(advisory_id)) {
        throw new HttpError(409, 'already_exists', `Advisory ${advisory_id} already exists`);
      }

      const pKey = pkgKey(ecosystem, pkg);
      const adv = {
        advisory_id,
        ecosystem,
        package: pkg,
        ranges,
        severity,
        likelihood,
        published_day: day,
        exploited_day: null,
      };
      const rangesJson = JSON.stringify(ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })));
      const fixBy = day + slaDaysForSeverity(severity);

      const newExposures = [];
      let allocHistId = this.state.nextExposureHistId;
      for (const dep of this.state.deployments.values()) {
        const running = dep.packages.get(pKey);
        if (running && versionInRanges(running.parsed, ranges)) {
          const histId = allocHistId++;
          newExposures.push({
            deployment_id: dep.deployment_id,
            advisory_id,
            opened_day: day,
            fix_by: fixBy,
            histId,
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
            likelihood,
            day,
            null
          );
          for (const exp of newExposures) {
            this.stmts.insertExposureHistory.run(
              exp.histId,
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by,
              null
            );
            this.stmts.upsertExposure.run(
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by,
              exp.histId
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
            const histEntry = {
              id: exp.histId,
              deployment_id: exp.deployment_id,
              advisory_id: exp.advisory_id,
              opened_day: exp.opened_day,
              fix_by: exp.fix_by,
              closed_day: null,
            };
            this.state.exposureHistory.push(histEntry);
            this.state.exposureHistoryById.set(histEntry.id, histEntry);
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
          this.state.nextExposureHistId = allocHistId;
        },
      };
    });
  }

  markAdvisoryExploited(caller, key, requestHash, advisoryId, { day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
      const adv = this.state.advisories.get(advisoryId);
      if (!adv) {
        throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
      }
      if (adv.exploited_day !== null) {
        throw new HttpError(409, 'already_exploited', `Advisory ${advisoryId} is already exploited`);
      }

      const responseAdv = {
        ...this.formatAdvisory(adv),
        exploited_day: day,
      };
      const responseBody = { advisory: responseAdv };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.setAdvisoryExploited.run(day, advisoryId);
        },
        applyMemory: () => {
          adv.exploited_day = day;
        },
      };
    });
  }

  submitScan(caller, key, requestHash, deploymentId, { day, packages }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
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

      const toDelete = [];
      const keptAdvIds = new Set();
      for (const exp of this.state.exposures.values()) {
        if (exp.deployment_id !== deploymentId) continue;
        const adv = this.state.advisories.get(exp.advisory_id);
        const running = nextPkgMap.get(pkgKey(adv.ecosystem, adv.package));
        if (running && versionInRanges(running.parsed, adv.ranges)) {
          keptAdvIds.add(exp.advisory_id);
        } else {
          toDelete.push(exp);
        }
      }

      const toInsert = [];
      let allocHistId = this.state.nextExposureHistId;
      for (const [pKey, running] of nextPkgMap.entries()) {
        const advList = this.state.advisoriesByPkg.get(pKey);
        if (!advList) continue;
        for (let i = 0; i < advList.length; i++) {
          const adv = advList[i];
          if (keptAdvIds.has(adv.advisory_id)) continue;
          if (versionInRanges(running.parsed, adv.ranges)) {
            const histId = allocHistId++;
            toInsert.push({
              deployment_id: deploymentId,
              advisory_id: adv.advisory_id,
              opened_day: day,
              fix_by: day + slaDaysForSeverity(adv.severity),
              histId,
            });
          }
        }
      }

      const formattedPackages = packages.map((p) => ({
        ecosystem: p.ecosystem,
        package: p.package,
        version: p.version,
      }));
      const packagesJson = JSON.stringify(formattedPackages);

      const responseBody = {
        deployment: {
          deployment_id: dep.deployment_id,
          team_id: dep.team_id,
          criticality: dep.criticality,
          windows: [...dep.windows],
          packages: formattedPackages,
          last_scan_day: day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.updateDeploymentLastScan.run(day, deploymentId);
          this.stmts.deleteDepPackages.run(deploymentId);
          for (const item of packages) {
            this.stmts.insertDepPackage.run(deploymentId, item.ecosystem, item.package, item.version);
          }
          this.stmts.upsertScanHistory.run(deploymentId, day, packagesJson);
          for (const exp of toDelete) {
            this.stmts.closeExposureHistory.run(day, exp.histId);
            this.stmts.deleteExposure.run(exp.deployment_id, exp.advisory_id);
          }
          for (const exp of toInsert) {
            this.stmts.insertExposureHistory.run(
              exp.histId,
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by,
              null
            );
            this.stmts.upsertExposure.run(
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by,
              exp.histId
            );
          }
        },
        applyMemory: () => {
          dep.packages = nextPkgMap;
          dep.last_scan_day = day;
          upsertHistoryEntry(dep.scanHistory, day, nextPkgMap);
          for (const exp of toDelete) {
            const histEntry = this.state.exposureHistoryById.get(exp.histId);
            if (histEntry) histEntry.closed_day = day;
            this.state.exposures.delete(expMapKey(exp.deployment_id, exp.advisory_id));
          }
          for (const exp of toInsert) {
            const histEntry = {
              id: exp.histId,
              deployment_id: exp.deployment_id,
              advisory_id: exp.advisory_id,
              opened_day: exp.opened_day,
              fix_by: exp.fix_by,
              closed_day: null,
            };
            this.state.exposureHistory.push(histEntry);
            this.state.exposureHistoryById.set(histEntry.id, histEntry);
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
          this.state.nextExposureHistId = allocHistId;
        },
      };
    });
  }

  changeDeployment(caller, key, requestHash, deploymentId, change) {
    return this._executeIdempotent(caller.callerId, key, requestHash, change.day, () => {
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
            this.stmts.upsertCritHistory.run(deploymentId, change.day, nextCriticality);
          }
          if (change.windows !== undefined) {
            this.stmts.upsertWinHistory.run(deploymentId, change.day, nextWindowsJson);
          }
        },
        applyMemory: () => {
          dep.criticality = nextCriticality;
          dep.windows = nextWindows;
          if (change.criticality !== undefined) {
            upsertHistoryEntry(dep.critHistory, change.day, nextCriticality);
          }
          if (change.windows !== undefined) {
            upsertHistoryEntry(dep.winHistory, change.day, [...nextWindows]);
          }
        },
      };
    });
  }

  createPlan(caller, key, requestHash, { day, slots }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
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

  // ---- State transfer (Stage 3 export + Stage 1/2/3 import) ----

  exportState() {
    const s = this.state;

    const teams = Array.from(s.teams.values())
      .map((t) => ({ team_id: t.team_id, token: t.token }))
      .sort((a, b) => cmpStr(a.team_id, b.team_id));

    const deployments = Array.from(s.deployments.values())
      .map((dep) => ({
        ...this.formatDeployment(dep),
        crit_history: dep.critHistory.map((h) => ({ day: h.day, criticality: h.value })),
        win_history: dep.winHistory.map((h) => ({ day: h.day, windows: [...h.value] })),
        scan_history: dep.scanHistory.map((h) => ({
          day: h.day,
          packages: formatPackagesArray(h.value),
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
      }))
      .sort(
        (a, b) =>
          cmpStr(a.deployment_id, b.deployment_id) ||
          a.from - b.from ||
          a.until - b.until ||
          a.day - b.day
      );

    const advisories = Array.from(s.advisories.values())
      .map((adv) => this.formatAdvisory(adv))
      .sort((a, b) => cmpStr(a.advisory_id, b.advisory_id));

    const exposures = Array.from(s.exposures.values())
      .map((e) => ({
        deployment_id: e.deployment_id,
        advisory_id: e.advisory_id,
        opened_day: e.opened_day,
        fix_by: e.fix_by,
      }))
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id));

    const exposure_history = s.exposureHistory
      .map((h) => ({
        id: h.id,
        deployment_id: h.deployment_id,
        advisory_id: h.advisory_id,
        opened_day: h.opened_day,
        fix_by: h.fix_by,
        closed_day: h.closed_day,
      }))
      .sort((a, b) => a.id - b.id);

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
      exposures,
      exposure_history,
      plans,
      idempotency,
    };

    const checksum = sha256Hex(canonicalJson(exportedState));
    return {
      format: EXPORT_FORMAT_STAGE3,
      checksum,
      state: exportedState,
    };
  }

  importState(doc) {
    assertExactKeys(doc, ['format', 'checksum', 'state']);
    const isStage1 = doc.format === EXPORT_FORMAT_STAGE1;
    const isStage2 = doc.format === EXPORT_FORMAT_STAGE2;
    const isStage3 = doc.format === EXPORT_FORMAT_STAGE3;
    if (!isStage1 && !isStage2 && !isStage3) {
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
    } else {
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
    }

    const nextState = createEmptyState();
    nextState.highest_day = validateDay(raw.highest_day, 'state.highest_day');
    if (isStage3) {
      nextState.min_as_of_day = validateDay(raw.min_as_of_day, 'state.min_as_of_day');
      if (nextState.min_as_of_day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'min_as_of_day exceeds highest_day');
      }
    } else {
      // Stage 1/2 takeover: days before imported highest_day are unavailable -> 422!
      nextState.min_as_of_day = nextState.highest_day;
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
      if (isStage1) {
        assertExactKeys(r, ['package', 'version', 'day']);
        ecosystem = 'plain';
      } else if (isStage2) {
        assertExactKeys(r, ['ecosystem', 'package', 'version', 'day']);
        ecosystem = validateEcosystem(r.ecosystem, 'releases[].ecosystem');
      } else {
        assertExactKeys(r, ['ecosystem', 'package', 'version', 'day', 'requires']);
        ecosystem = validateEcosystem(r.ecosystem, 'releases[].ecosystem');
      }
      const pkg = validatePackageName(r.package, 'releases[].package');
      const { version, parsed } = validateVersion(ecosystem, r.version, 'releases[].version');
      const day = validateDay(r.day, 'releases[].day');
      if (day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'release.day exceeds highest_day');
      }
      if (isStage3) {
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
        yanked: false,
        yanked_day: null,
        requires,
      });
    }

    // yanks (Stage 2/3)
    if (isStage2 || isStage3) {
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

    // Helper to validate a deployment package array (for current packages or historical scans)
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
      if (isStage3) {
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

      let critHistory;
      let winHistory;
      let scanHistory;

      if (isStage3) {
        if (!Array.isArray(d.crit_history) || d.crit_history.length === 0) {
          throw new HttpError(422, 'validation_failed', 'crit_history must be a non-empty array');
        }
        critHistory = [];
        let prevDay = -1;
        for (const h of d.crit_history) {
          assertExactKeys(h, ['day', 'criticality']);
          const hDay = validateDay(h.day, 'crit_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid crit_history day ordering');
          }
          const hCrit = validateInt(h.criticality, 1, 5, 'crit_history[].criticality');
          critHistory.push({ day: hDay, value: hCrit });
          prevDay = hDay;
        }
        if (critHistory[critHistory.length - 1].value !== criticality) {
          throw new HttpError(422, 'validation_failed', 'crit_history does not match current criticality');
        }

        if (!Array.isArray(d.win_history) || d.win_history.length === 0) {
          throw new HttpError(422, 'validation_failed', 'win_history must be a non-empty array');
        }
        winHistory = [];
        prevDay = -1;
        for (const h of d.win_history) {
          assertExactKeys(h, ['day', 'windows']);
          const hDay = validateDay(h.day, 'win_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid win_history day ordering');
          }
          const hWin = validateWindows(h.windows);
          winHistory.push({ day: hDay, value: hWin });
          prevDay = hDay;
        }
        if (JSON.stringify(winHistory[winHistory.length - 1].value) !== JSON.stringify(windows)) {
          throw new HttpError(422, 'validation_failed', 'win_history does not match current windows');
        }

        if (!Array.isArray(d.scan_history)) {
          throw new HttpError(422, 'validation_failed', 'scan_history must be an array');
        }
        scanHistory = [];
        prevDay = -1;
        for (const h of d.scan_history) {
          assertExactKeys(h, ['day', 'packages']);
          const hDay = validateDay(h.day, 'scan_history[].day');
          if (hDay <= prevDay || hDay > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'Invalid scan_history day ordering');
          }
          const hPkgs = parseValidatedPkgMap(h.packages, false, 'scan_history[].packages');
          scanHistory.push({ day: hDay, value: hPkgs });
          prevDay = hDay;
        }
        if (last_scan_day === null) {
          if (scanHistory.length !== 0) {
            throw new HttpError(422, 'validation_failed', 'scan_history non-empty when last_scan_day is null');
          }
        } else {
          if (
            scanHistory.length === 0 ||
            scanHistory[scanHistory.length - 1].day !== last_scan_day
          ) {
            throw new HttpError(422, 'validation_failed', 'scan_history does not match last_scan_day');
          }
          if (
            JSON.stringify(formatPackagesArray(scanHistory[scanHistory.length - 1].value)) !==
            JSON.stringify(formatPackagesArray(pkgMap))
          ) {
            throw new HttpError(422, 'validation_failed', 'scan_history latest packages mismatch');
          }
        }
      } else {
        // Stage 1/2 takeover: seed history at imported.highest_day (and actual last_scan_day for scans).
        critHistory = [{ day: nextState.highest_day, value: criticality }];
        winHistory = [{ day: nextState.highest_day, value: [...windows] }];
        scanHistory = last_scan_day !== null ? [{ day: last_scan_day, value: pkgMap }] : [];
      }

      nextState.deployments.set(deployment_id, {
        deployment_id,
        team_id,
        criticality,
        windows,
        packages: pkgMap,
        last_scan_day,
        critHistory,
        winHistory,
        scanHistory,
      });
    }

    // freezes (Stage 2/3)
    if (isStage2 || isStage3) {
      if (!Array.isArray(raw.freezes)) {
        throw new HttpError(422, 'validation_failed', 'freezes must be an array');
      }
      for (const f of raw.freezes) {
        assertExactKeys(f, ['deployment_id', 'from', 'until', 'day']);
        const deployment_id = validateId(f.deployment_id, 'freezes[].deployment_id');
        if (!nextState.deployments.has(deployment_id)) {
          throw new HttpError(422, 'validation_failed', `Freeze references unknown deployment: ${deployment_id}`);
        }
        const day = validateDay(f.day, 'freezes[].day');
        if (day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'freeze.day exceeds highest_day');
        }
        const from = validateDay(f.from, 'freezes[].from');
        const until = validateDay(f.until, 'freezes[].until');
        if (from < day || until < from) {
          throw new HttpError(422, 'validation_failed', 'Invalid freeze interval');
        }
        const freeze = { deployment_id, from, until, day };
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
          throw new HttpError(422, 'validation_failed', 'exploited_day out of valid range');
        }
      }
      const adv = {
        advisory_id,
        ecosystem,
        package: pkg,
        ranges,
        severity,
        likelihood,
        published_day,
        exploited_day,
      };
      nextState.advisories.set(advisory_id, adv);
      const pKey = pkgKey(ecosystem, pkg);
      let list = nextState.advisoriesByPkg.get(pKey);
      if (!list) {
        list = [];
        nextState.advisoriesByPkg.set(pKey, list);
      }
      list.push(adv);
    }

    // exposures (validate exact Rule 2 consistency!)
    if (!Array.isArray(raw.exposures)) {
      throw new HttpError(422, 'validation_failed', 'exposures must be an array');
    }
    const parsedOpenExposures = new Map();
    for (const e of raw.exposures) {
      assertExactKeys(e, ['deployment_id', 'advisory_id', 'opened_day', 'fix_by']);
      const deployment_id = validateId(e.deployment_id, 'exposures[].deployment_id');
      const advisory_id = validateId(e.advisory_id, 'exposures[].advisory_id');
      const dep = nextState.deployments.get(deployment_id);
      const adv = nextState.advisories.get(advisory_id);
      if (!dep || !adv) {
        throw new HttpError(422, 'validation_failed', 'Exposure references unknown deployment or advisory');
      }
      const opened_day = validateDay(e.opened_day, 'exposures[].opened_day');
      if (opened_day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'exposure.opened_day exceeds highest_day');
      }
      const expectedFixBy = opened_day + slaDaysForSeverity(adv.severity);
      const fix_by = validateDay(e.fix_by, 'exposures[].fix_by');
      if (fix_by !== expectedFixBy) {
        throw new HttpError(422, 'validation_failed', 'exposure.fix_by does not match SLA rule');
      }
      const running = dep.packages.get(pkgKey(adv.ecosystem, adv.package));
      if (!running || !versionInRanges(running.parsed, adv.ranges)) {
        throw new HttpError(422, 'validation_failed', 'Exposure violates Rule 2');
      }
      const k = expMapKey(deployment_id, advisory_id);
      if (parsedOpenExposures.has(k)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate exposure');
      }
      parsedOpenExposures.set(k, { deployment_id, advisory_id, opened_day, fix_by });
    }

    // Verify no missing exposures under Rule 2
    for (const dep of nextState.deployments.values()) {
      for (const [pKey, running] of dep.packages.entries()) {
        const advList = nextState.advisoriesByPkg.get(pKey);
        if (!advList) continue;
        for (const adv of advList) {
          if (versionInRanges(running.parsed, adv.ranges)) {
            if (!parsedOpenExposures.has(expMapKey(dep.deployment_id, adv.advisory_id))) {
              throw new HttpError(422, 'validation_failed', 'Missing open exposure required by Rule 2');
            }
          }
        }
      }
    }

    // exposure_history
    if (isStage3) {
      if (!Array.isArray(raw.exposure_history)) {
        throw new HttpError(422, 'validation_failed', 'exposure_history must be an array');
      }
      let maxId = 0;
      const openFromHistory = new Map();
      for (const h of raw.exposure_history) {
        assertExactKeys(h, ['id', 'deployment_id', 'advisory_id', 'opened_day', 'fix_by', 'closed_day']);
        const id = validateInt(h.id, 1, Number.MAX_SAFE_INTEGER, 'exposure_history[].id');
        if (nextState.exposureHistoryById.has(id)) {
          throw new HttpError(422, 'validation_failed', 'Duplicate exposure_history id');
        }
        const deployment_id = validateId(h.deployment_id, 'exposure_history[].deployment_id');
        const advisory_id = validateId(h.advisory_id, 'exposure_history[].advisory_id');
        const dep = nextState.deployments.get(deployment_id);
        const adv = nextState.advisories.get(advisory_id);
        if (!dep || !adv) {
          throw new HttpError(422, 'validation_failed', 'exposure_history references unknown dep or adv');
        }
        const opened_day = validateDay(h.opened_day, 'exposure_history[].opened_day');
        if (opened_day > nextState.highest_day) {
          throw new HttpError(422, 'validation_failed', 'exposure_history.opened_day exceeds highest_day');
        }
        const fix_by = validateDay(h.fix_by, 'exposure_history[].fix_by');
        if (fix_by !== opened_day + slaDaysForSeverity(adv.severity)) {
          throw new HttpError(422, 'validation_failed', 'exposure_history.fix_by mismatch');
        }
        let closed_day = null;
        if (h.closed_day !== null) {
          closed_day = validateDay(h.closed_day, 'exposure_history[].closed_day');
          if (closed_day < opened_day || closed_day > nextState.highest_day) {
            throw new HttpError(422, 'validation_failed', 'exposure_history.closed_day out of range');
          }
        }
        const entry = { id, deployment_id, advisory_id, opened_day, fix_by, closed_day };
        nextState.exposureHistory.push(entry);
        nextState.exposureHistoryById.set(id, entry);
        if (id > maxId) maxId = id;

        if (closed_day === null) {
          const k = expMapKey(deployment_id, advisory_id);
          if (openFromHistory.has(k)) {
            throw new HttpError(422, 'validation_failed', 'Multiple open intervals in exposure_history');
          }
          openFromHistory.set(k, entry);
        }
      }
      if (openFromHistory.size !== parsedOpenExposures.size) {
        throw new HttpError(422, 'validation_failed', 'exposure_history open count mismatches exposures');
      }
      for (const [k, exp] of parsedOpenExposures.entries()) {
        const h = openFromHistory.get(k);
        if (!h || h.opened_day !== exp.opened_day || h.fix_by !== exp.fix_by) {
          throw new HttpError(422, 'validation_failed', 'exposure_history does not match open exposures');
        }
        nextState.exposures.set(k, { ...exp, histId: h.id });
      }
      nextState.nextExposureHistId = maxId + 1;
    } else {
      // Stage 1/2 takeover: create 1 open interval per open exposure.
      let allocId = 1;
      const sortedExps = Array.from(parsedOpenExposures.values()).sort(
        (a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id)
      );
      for (const exp of sortedExps) {
        const id = allocId++;
        const entry = {
          id,
          deployment_id: exp.deployment_id,
          advisory_id: exp.advisory_id,
          opened_day: exp.opened_day,
          fix_by: exp.fix_by,
          closed_day: null,
        };
        nextState.exposureHistory.push(entry);
        nextState.exposureHistoryById.set(id, entry);
        nextState.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), {
          ...exp,
          histId: id,
        });
      }
      nextState.nextExposureHistId = allocId;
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
      const slots = validateInt(p.slots, 0, 1000, 'plans[].slots');
      if (nextState.plans.has(day)) {
        throw new HttpError(422, 'validation_failed', `Duplicate plan for day ${day}`);
      }
      if (!Array.isArray(p.upgrades)) {
        throw new HttpError(422, 'validation_failed', 'Invalid plan upgrades');
      }
      const seenDepPkg = new Set();
      const upgrades = [];
      const upgradesWithParsed = [];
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
        const { version, parsed } = validateVersion(
          ecosystem,
          u.version,
          'plans[].upgrades[].version'
        );
        const dupKey = `${deployment_id}\0${ecosystem}\0${pkg}`;
        if (seenDepPkg.has(dupKey)) {
          throw new HttpError(422, 'validation_failed', 'Duplicate (deployment, ecosystem, package) in plan');
        }
        seenDepPkg.add(dupKey);
        upgrades.push({ deployment_id, ecosystem, package: pkg, version });
        upgradesWithParsed.push({ deployment_id, ecosystem, package: pkg, version, parsed });
      }
      if (countPlanSlots(upgradesWithParsed) > slots) {
        throw new HttpError(422, 'validation_failed', 'Plan upgrades exceed slot budget');
      }
      upgrades.sort(
        (a, b) =>
          cmpStr(a.deployment_id, b.deployment_id) ||
          cmpStr(a.ecosystem, b.ecosystem) ||
          cmpStr(a.package, b.package)
      );
      nextState.plans.set(day, { day, slots, upgrades });
    }

    // idempotency (preserved verbatim — including pre-export Stage-1/2 responses!)
    if (!Array.isArray(raw.idempotency)) {
      throw new HttpError(422, 'validation_failed', 'idempotency must be an array');
    }
    for (const r of raw.idempotency) {
      assertExactKeys(r, ['caller', 'key', 'request_hash', 'status', 'response']);
      if (typeof r.caller !== 'string' || r.caller.length === 0) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency caller');
      }
      if (typeof r.key !== 'string' || r.key.length < 1 || r.key.length > 200) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency key');
      }
      if (typeof r.request_hash !== 'string' || !HEX64_RE.test(r.request_hash)) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency request_hash');
      }
      const status = validateInt(r.status, 100, 599, 'idempotency[].status');
      if (!isPlainObject(r.response)) {
        throw new HttpError(422, 'validation_failed', 'Invalid idempotency response');
      }
      const k = idemMapKey(r.caller, r.key);
      if (nextState.idempotency.has(k)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate idempotency record');
      }
      nextState.idempotency.set(k, {
        caller: r.caller,
        key: r.key,
        request_hash: r.request_hash,
        status,
        response: r.response,
      });
    }

    // Commit entire state atomically into SQLite
    this._runInTx(() => {
      this._clearAllTablesInTx();
      this.stmts.setMeta.run('highest_day', String(nextState.highest_day));
      this.stmts.setMeta.run('min_as_of_day', String(nextState.min_as_of_day));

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
        for (const info of dep.packages.values()) {
          this.stmts.insertDepPackage.run(
            dep.deployment_id,
            info.ecosystem,
            info.package,
            info.version
          );
        }
        for (const h of dep.critHistory) {
          this.stmts.upsertCritHistory.run(dep.deployment_id, h.day, h.value);
        }
        for (const h of dep.winHistory) {
          this.stmts.upsertWinHistory.run(dep.deployment_id, h.day, JSON.stringify(h.value));
        }
        for (const h of dep.scanHistory) {
          this.stmts.upsertScanHistory.run(
            dep.deployment_id,
            h.day,
            JSON.stringify(formatPackagesArray(h.value))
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
            rel.yanked_day,
            JSON.stringify(formatRequires(rel.requires))
          );
        }
      }

      for (const f of nextState.freezes) {
        this.stmts.insertFreeze.run(f.deployment_id, f.from, f.until, f.day);
      }

      for (const adv of nextState.advisories.values()) {
        this.stmts.insertAdvisory.run(
          adv.advisory_id,
          adv.ecosystem,
          adv.package,
          JSON.stringify(adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed }))),
          adv.severity,
          adv.likelihood,
          adv.published_day,
          adv.exploited_day
        );
      }

      for (const h of nextState.exposureHistory) {
        this.stmts.insertExposureHistory.run(
          h.id,
          h.deployment_id,
          h.advisory_id,
          h.opened_day,
          h.fix_by,
          h.closed_day
        );
      }

      for (const exp of nextState.exposures.values()) {
        this.stmts.upsertExposure.run(
          exp.deployment_id,
          exp.advisory_id,
          exp.opened_day,
          exp.fix_by,
          exp.histId
        );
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
