import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { computeOptimizedPlan } from './planner.js';
import {
  HEX64_RE,
  HttpError,
  assertExactKeys,
  canonicalJson,
  cmpStr,
  compareTuple,
  compileRange,
  isPlainObject,
  parseVersion,
  sha256Hex,
  slaDaysForSeverity,
  validateDay,
  validateId,
  validateInt,
  validatePackageName,
  validateRanges,
  validateTokenString,
  validateVersion,
  validateWindows,
  versionInRanges,
} from './validation.js';

export const EXPORT_FORMAT = 'exposure-stage1-state-v1';

function expMapKey(depId, advId) {
  return `${depId}\0${advId}`;
}

function idemMapKey(caller, key) {
  return `${caller}\0${key}`;
}

function createEmptyState() {
  return {
    highest_day: 0,
    roleTokens: {
      feed: null,
      scanner: null,
      ops: null,
    },
    activeTokens: new Map(), // token -> { type: 'feed'|'scanner'|'ops'|'team', callerId, team_id? }
    usedTokens: new Set(),
    teams: new Map(), // team_id -> { team_id, token }
    deployments: new Map(), // deployment_id -> { deployment_id, team_id, criticality, windows: number[], packages: Map<pkg, {version, versionTuple}>, last_scan_day: number|null }
    releasesByPackage: new Map(), // pkg -> Map<version, { package, version, versionTuple, day }>
    advisories: new Map(), // advisory_id -> { advisory_id, package, ranges, severity, likelihood, published_day, exploited_day }
    advisoriesByPackage: new Map(), // pkg -> Advisory[]
    exposures: new Map(), // `${depId}\0${advId}` -> { deployment_id, advisory_id, opened_day, fix_by }
    plans: new Map(), // day -> { day, slots, upgrades: [{deployment_id, package, version}] }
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
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        PRIMARY KEY (deployment_id, package)
      );

      CREATE TABLE IF NOT EXISTS releases (
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        day INTEGER NOT NULL,
        PRIMARY KEY (package, version)
      );

      CREATE TABLE IF NOT EXISTS advisories (
        advisory_id TEXT PRIMARY KEY,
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

    const row = this.db.prepare("SELECT v FROM meta WHERE k = 'highest_day'").get();
    if (!row) {
      this.db.prepare("INSERT INTO meta (k, v) VALUES ('highest_day', '0')").run();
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
        'INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)'
      ),
      insertRelease: this.db.prepare('INSERT INTO releases (package, version, day) VALUES (?, ?, ?)'),
      insertAdvisory: this.db.prepare(
        'INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ),
      setAdvisoryExploited: this.db.prepare('UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?'),
      upsertExposure: this.db.prepare(
        'INSERT OR REPLACE INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)'
      ),
      deleteExposure: this.db.prepare(
        'DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?'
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
        criticality: row.criticality,
        windows: JSON.parse(row.windows_json),
        packages: new Map(),
        last_scan_day: row.last_scan_day === null ? null : Number(row.last_scan_day),
      });
    }

    for (const row of this.db
      .prepare('SELECT deployment_id, package, version FROM deployment_packages')
      .all()) {
      const dep = s.deployments.get(row.deployment_id);
      if (dep) {
        dep.packages.set(row.package, {
          version: row.version,
          versionTuple: parseVersion(row.version),
        });
      }
    }

    for (const row of this.db.prepare('SELECT package, version, day FROM releases').all()) {
      let pkgMap = s.releasesByPackage.get(row.package);
      if (!pkgMap) {
        pkgMap = new Map();
        s.releasesByPackage.set(row.package, pkgMap);
      }
      pkgMap.set(row.version, {
        package: row.package,
        version: row.version,
        versionTuple: parseVersion(row.version),
        day: Number(row.day),
      });
    }

    for (const row of this.db
      .prepare(
        'SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories'
      )
      .all()) {
      const rawRanges = JSON.parse(row.ranges_json);
      const compiledRanges = rawRanges.map((r) => compileRange(r));
      const adv = {
        advisory_id: row.advisory_id,
        package: row.package,
        ranges: compiledRanges,
        severity: Number(row.severity),
        likelihood: Number(row.likelihood),
        published_day: Number(row.published_day),
        exploited_day: row.exploited_day === null ? null : Number(row.exploited_day),
      };
      s.advisories.set(adv.advisory_id, adv);
      let list = s.advisoriesByPackage.get(adv.package);
      if (!list) {
        list = [];
        s.advisoriesByPackage.set(adv.package, list);
      }
      list.push(adv);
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
      DELETE FROM releases;
      DELETE FROM advisories;
      DELETE FROM exposures;
      DELETE FROM plans;
      DELETE FROM idempotency;
    `);
  }

  // ---- Read helpers ----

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
      package: adv.package,
      ranges: adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })),
      severity: adv.severity,
      likelihood: adv.likelihood,
      published_day: adv.published_day,
      exploited_day: adv.exploited_day,
    };
  }

  formatDeployment(dep) {
    const packages = [];
    for (const [pkg, info] of dep.packages.entries()) {
      packages.push({ package: pkg, version: info.version });
    }
    packages.sort((a, b) => cmpStr(a.package, b.package));
    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality: dep.criticality,
      windows: [...dep.windows],
      packages,
      last_scan_day: dep.last_scan_day,
    };
  }

  getAdvisory(advisoryId) {
    const adv = this.state.advisories.get(advisoryId);
    if (!adv) {
      throw new HttpError(404, 'not_found', `Unknown advisory: ${advisoryId}`);
    }
    return { advisory: this.formatAdvisory(adv) };
  }

  getDeployment(caller, deploymentId) {
    const dep = this.state.deployments.get(deploymentId);
    if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
      throw new HttpError(404, 'not_found', `Unknown deployment: ${deploymentId}`);
    }
    return { deployment: this.formatDeployment(dep) };
  }

  getExposures(caller, { deployment_id, limit, after }) {
    if (deployment_id !== null) {
      const dep = this.state.deployments.get(deployment_id);
      if (!dep || (caller.type === 'team' && dep.team_id !== caller.team_id)) {
        throw new HttpError(404, 'not_found', `Unknown deployment: ${deployment_id}`);
      }
    }

    const d = this.state.highest_day;
    const list = [];

    for (const exp of this.state.exposures.values()) {
      if (deployment_id !== null && exp.deployment_id !== deployment_id) continue;
      const dep = this.state.deployments.get(exp.deployment_id);
      if (caller.type === 'team' && dep.team_id !== caller.team_id) continue;
      if (after !== null) {
        const depCmp = cmpStr(exp.deployment_id, after.deployment_id);
        if (depCmp < 0) continue;
        if (depCmp === 0 && cmpStr(exp.advisory_id, after.advisory_id) <= 0) continue;
      }
      list.push(exp);
    }

    list.sort(
      (a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.advisory_id, b.advisory_id)
    );

    const has_more = list.length > limit;
    const slice = list.slice(0, limit);
    const exposures = slice.map((exp) => {
      const dep = this.state.deployments.get(exp.deployment_id);
      const adv = this.state.advisories.get(exp.advisory_id);
      const pkgInfo = dep.packages.get(adv.package);
      return {
        deployment_id: exp.deployment_id,
        advisory_id: exp.advisory_id,
        package: adv.package,
        version: pkgInfo.version,
        opened_day: exp.opened_day,
        fix_by: exp.fix_by,
        exploited: adv.exploited_day !== null,
        overdue: d > exp.fix_by,
      };
    });

    return { exposures, has_more };
  }

  getSummary() {
    const d = this.state.highest_day;
    let open_exposures = 0;
    let overdue = 0;
    let exploited_open = 0;
    let riskBig = 0n;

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
      });
    }

    this._runInTx(() => {
      this._clearAllTablesInTx();
      this.stmts.setMeta.run('highest_day', '0');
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
        this.stmts.upsertDeployment.run(
          d.deployment_id,
          d.team_id,
          d.criticality,
          JSON.stringify(d.windows),
          null
        );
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

  publishRelease(caller, key, requestHash, { pkg, version, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
      const existingPkg = this.state.releasesByPackage.get(pkg);
      if (existingPkg && existingPkg.has(version)) {
        throw new HttpError(409, 'already_released', `Release ${pkg}@${version} already exists`);
      }
      const versionTuple = parseVersion(version);
      const responseBody = { release: { package: pkg, version, day } };

      return {
        status: 201,
        body: responseBody,
        writeDb: () => {
          this.stmts.insertRelease.run(pkg, version, day);
        },
        applyMemory: () => {
          let pkgMap = this.state.releasesByPackage.get(pkg);
          if (!pkgMap) {
            pkgMap = new Map();
            this.state.releasesByPackage.set(pkg, pkgMap);
          }
          pkgMap.set(version, { package: pkg, version, versionTuple, day });
        },
      };
    });
  }

  publishAdvisory(caller, key, requestHash, { advisory_id, pkg, ranges, severity, likelihood, day }) {
    return this._executeIdempotent(caller.callerId, key, requestHash, day, () => {
      if (this.state.advisories.has(advisory_id)) {
        throw new HttpError(409, 'already_exists', `Advisory ${advisory_id} already exists`);
      }

      const adv = {
        advisory_id,
        package: pkg,
        ranges,
        severity,
        likelihood,
        published_day: day,
        exploited_day: null,
      };
      const rangesJson = JSON.stringify(ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })));
      const fixBy = day + slaDaysForSeverity(severity);

      // Compute newly opened exposures for deployments currently running `pkg` inside `ranges`.
      const newExposures = [];
      for (const dep of this.state.deployments.values()) {
        const running = dep.packages.get(pkg);
        if (running && versionInRanges(running.versionTuple, ranges)) {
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
            pkg,
            rangesJson,
            severity,
            likelihood,
            day,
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
          let advList = this.state.advisoriesByPackage.get(pkg);
          if (!advList) {
            advList = [];
            this.state.advisoriesByPackage.set(pkg, advList);
          }
          advList.push(adv);
          for (const exp of newExposures) {
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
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

      // Check every (package, version) has been released.
      const nextPkgMap = new Map();
      for (const item of packages) {
        const pkgRel = this.state.releasesByPackage.get(item.package);
        const rel = pkgRel ? pkgRel.get(item.version) : null;
        if (!rel) {
          throw new HttpError(
            409,
            'unknown_release',
            `Release ${item.package}@${item.version} has not been published`
          );
        }
        nextPkgMap.set(item.package, {
          version: item.version,
          versionTuple: rel.versionTuple,
        });
      }

      // Reconcile exposures for this deployment:
      // 1. Existing open exposures on dep: keep if still in range (same opened_day & fix_by), else close.
      const toDelete = [];
      const keptAdvIds = new Set();
      for (const exp of this.state.exposures.values()) {
        if (exp.deployment_id !== deploymentId) continue;
        const adv = this.state.advisories.get(exp.advisory_id);
        const running = nextPkgMap.get(adv.package);
        if (running && versionInRanges(running.versionTuple, adv.ranges)) {
          keptAdvIds.add(exp.advisory_id);
        } else {
          toDelete.push(exp);
        }
      }

      // 2. Advisories matching newly scanned packages that weren't already open -> open new exposure.
      const toInsert = [];
      for (const [pkg, running] of nextPkgMap.entries()) {
        const advList = this.state.advisoriesByPackage.get(pkg);
        if (!advList) continue;
        for (let i = 0; i < advList.length; i++) {
          const adv = advList[i];
          if (keptAdvIds.has(adv.advisory_id)) continue;
          if (versionInRanges(running.versionTuple, adv.ranges)) {
            toInsert.push({
              deployment_id: deploymentId,
              advisory_id: adv.advisory_id,
              opened_day: day,
              fix_by: day + slaDaysForSeverity(adv.severity),
            });
          }
        }
      }

      const responseBody = {
        deployment: {
          deployment_id: dep.deployment_id,
          team_id: dep.team_id,
          criticality: dep.criticality,
          windows: [...dep.windows],
          packages: packages.map((p) => ({ package: p.package, version: p.version })),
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
            this.stmts.insertDepPackage.run(deploymentId, item.package, item.version);
          }
          for (const exp of toDelete) {
            this.stmts.deleteExposure.run(exp.deployment_id, exp.advisory_id);
          }
          for (const exp of toInsert) {
            this.stmts.upsertExposure.run(
              exp.deployment_id,
              exp.advisory_id,
              exp.opened_day,
              exp.fix_by
            );
          }
        },
        applyMemory: () => {
          dep.packages = nextPkgMap;
          dep.last_scan_day = day;
          for (const exp of toDelete) {
            this.state.exposures.delete(expMapKey(exp.deployment_id, exp.advisory_id));
          }
          for (const exp of toInsert) {
            this.state.exposures.set(expMapKey(exp.deployment_id, exp.advisory_id), exp);
          }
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

      const packages = [];
      for (const [pkg, info] of dep.packages.entries()) {
        packages.push({ package: pkg, version: info.version });
      }
      packages.sort((a, b) => cmpStr(a.package, b.package));

      const responseBody = {
        deployment: {
          deployment_id: dep.deployment_id,
          team_id: dep.team_id,
          criticality: nextCriticality,
          windows: nextWindows,
          packages,
          last_scan_day: dep.last_scan_day,
        },
      };

      return {
        status: 200,
        body: responseBody,
        writeDb: () => {
          this.stmts.updateDeploymentMeta.run(nextCriticality, nextWindowsJson, deploymentId);
        },
        applyMemory: () => {
          dep.criticality = nextCriticality;
          dep.windows = nextWindows;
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

  // ---- State transfer (Section 13) ----

  exportState() {
    const s = this.state;

    const teams = Array.from(s.teams.values())
      .map((t) => ({ team_id: t.team_id, token: t.token }))
      .sort((a, b) => cmpStr(a.team_id, b.team_id));

    const deployments = Array.from(s.deployments.values())
      .map((dep) => this.formatDeployment(dep))
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id));

    const releases = [];
    for (const pkgMap of s.releasesByPackage.values()) {
      for (const rel of pkgMap.values()) {
        releases.push({ package: rel.package, version: rel.version, day: rel.day });
      }
    }
    releases.sort(
      (a, b) => cmpStr(a.package, b.package) || compareTuple(parseVersion(a.version), parseVersion(b.version))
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

    const plans = Array.from(s.plans.values())
      .map((p) => ({
        day: p.day,
        slots: p.slots,
        upgrades: p.upgrades
          .map((u) => ({
            deployment_id: u.deployment_id,
            package: u.package,
            version: u.version,
          }))
          .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.package, b.package)),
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
      role_tokens: {
        feed: s.roleTokens.feed,
        scanner: s.roleTokens.scanner,
        ops: s.roleTokens.ops,
      },
      used_tokens,
      teams,
      deployments,
      releases,
      advisories,
      exposures,
      plans,
      idempotency,
    };

    const checksum = sha256Hex(canonicalJson(exportedState));
    return {
      format: EXPORT_FORMAT,
      checksum,
      state: exportedState,
    };
  }

  importState(doc) {
    assertExactKeys(doc, ['format', 'checksum', 'state']);
    if (doc.format !== EXPORT_FORMAT) {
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

    const nextState = createEmptyState();
    nextState.highest_day = validateDay(raw.highest_day, 'state.highest_day');

    // role_tokens: either all null (uninitialized) or all valid unique strings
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

    // releases (load before deployments so we can validate deployment running packages)
    if (!Array.isArray(raw.releases)) {
      throw new HttpError(422, 'validation_failed', 'releases must be an array');
    }
    for (const r of raw.releases) {
      assertExactKeys(r, ['package', 'version', 'day']);
      const pkg = validatePackageName(r.package, 'releases[].package');
      const version = validateVersion(r.version, 'releases[].version');
      const day = validateDay(r.day, 'releases[].day');
      if (day > nextState.highest_day) {
        throw new HttpError(422, 'validation_failed', 'release.day exceeds highest_day');
      }
      let pkgMap = nextState.releasesByPackage.get(pkg);
      if (!pkgMap) {
        pkgMap = new Map();
        nextState.releasesByPackage.set(pkg, pkgMap);
      }
      if (pkgMap.has(version)) {
        throw new HttpError(422, 'validation_failed', `Duplicate release ${pkg}@${version}`);
      }
      pkgMap.set(version, {
        package: pkg,
        version,
        versionTuple: parseVersion(version),
        day,
      });
    }

    // deployments
    if (!Array.isArray(raw.deployments)) {
      throw new HttpError(422, 'validation_failed', 'deployments must be an array');
    }
    for (const d of raw.deployments) {
      assertExactKeys(d, [
        'deployment_id',
        'team_id',
        'criticality',
        'windows',
        'packages',
        'last_scan_day',
      ]);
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
      if (!Array.isArray(d.packages)) {
        throw new HttpError(422, 'validation_failed', 'deployments[].packages must be an array');
      }
      if (last_scan_day === null && d.packages.length > 0) {
        throw new HttpError(422, 'validation_failed', 'packages present without last_scan_day');
      }
      const pkgMap = new Map();
      for (const p of d.packages) {
        assertExactKeys(p, ['package', 'version']);
        const pkg = validatePackageName(p.package, 'deployments[].packages[].package');
        const version = validateVersion(p.version, 'deployments[].packages[].version');
        if (pkgMap.has(pkg)) {
          throw new HttpError(422, 'validation_failed', `Duplicate package ${pkg} on deployment`);
        }
        const rels = nextState.releasesByPackage.get(pkg);
        const rel = rels ? rels.get(version) : null;
        if (!rel) {
          throw new HttpError(422, 'validation_failed', `Deployment runs unknown release ${pkg}@${version}`);
        }
        pkgMap.set(pkg, { version, versionTuple: rel.versionTuple });
      }
      nextState.deployments.set(deployment_id, {
        deployment_id,
        team_id,
        criticality,
        windows,
        packages: pkgMap,
        last_scan_day,
      });
    }

    // advisories
    if (!Array.isArray(raw.advisories)) {
      throw new HttpError(422, 'validation_failed', 'advisories must be an array');
    }
    for (const a of raw.advisories) {
      assertExactKeys(a, [
        'advisory_id',
        'package',
        'ranges',
        'severity',
        'likelihood',
        'published_day',
        'exploited_day',
      ]);
      const advisory_id = validateId(a.advisory_id, 'advisories[].advisory_id');
      if (nextState.advisories.has(advisory_id)) {
        throw new HttpError(422, 'validation_failed', `Duplicate advisory_id: ${advisory_id}`);
      }
      const pkg = validatePackageName(a.package, 'advisories[].package');
      const ranges = validateRanges(a.ranges);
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
        package: pkg,
        ranges,
        severity,
        likelihood,
        published_day,
        exploited_day,
      };
      nextState.advisories.set(advisory_id, adv);
      let list = nextState.advisoriesByPackage.get(pkg);
      if (!list) {
        list = [];
        nextState.advisoriesByPackage.set(pkg, list);
      }
      list.push(adv);
    }

    // exposures (validate exact Rule 2 consistency!)
    if (!Array.isArray(raw.exposures)) {
      throw new HttpError(422, 'validation_failed', 'exposures must be an array');
    }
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
      const running = dep.packages.get(adv.package);
      if (!running || !versionInRanges(running.versionTuple, adv.ranges)) {
        throw new HttpError(422, 'validation_failed', 'Exposure violates Rule 2');
      }
      const k = expMapKey(deployment_id, advisory_id);
      if (nextState.exposures.has(k)) {
        throw new HttpError(422, 'validation_failed', 'Duplicate exposure');
      }
      nextState.exposures.set(k, { deployment_id, advisory_id, opened_day, fix_by });
    }

    // Verify no missing exposures under Rule 2
    for (const dep of nextState.deployments.values()) {
      for (const [pkg, running] of dep.packages.entries()) {
        const advList = nextState.advisoriesByPackage.get(pkg);
        if (!advList) continue;
        for (const adv of advList) {
          if (versionInRanges(running.versionTuple, adv.ranges)) {
            if (!nextState.exposures.has(expMapKey(dep.deployment_id, adv.advisory_id))) {
              throw new HttpError(422, 'validation_failed', 'Missing open exposure required by Rule 2');
            }
          }
        }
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
      const slots = validateInt(p.slots, 0, 1000, 'plans[].slots');
      if (nextState.plans.has(day)) {
        throw new HttpError(422, 'validation_failed', `Duplicate plan for day ${day}`);
      }
      if (!Array.isArray(p.upgrades) || p.upgrades.length > slots) {
        throw new HttpError(422, 'validation_failed', 'Invalid plan upgrades');
      }
      const upgrades = [];
      for (const u of p.upgrades) {
        assertExactKeys(u, ['deployment_id', 'package', 'version']);
        const deployment_id = validateId(u.deployment_id, 'plans[].upgrades[].deployment_id');
        const pkg = validatePackageName(u.package, 'plans[].upgrades[].package');
        const version = validateVersion(u.version, 'plans[].upgrades[].version');
        upgrades.push({ deployment_id, package: pkg, version });
      }
      upgrades.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.package, b.package));
      nextState.plans.set(day, { day, slots, upgrades });
    }

    // idempotency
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
      for (const d of nextState.deployments.values()) {
        this.stmts.upsertDeployment.run(
          d.deployment_id,
          d.team_id,
          d.criticality,
          JSON.stringify(d.windows),
          d.last_scan_day
        );
        for (const [pkg, info] of d.packages.entries()) {
          this.stmts.insertDepPackage.run(d.deployment_id, pkg, info.version);
        }
      }
      for (const pkgMap of nextState.releasesByPackage.values()) {
        for (const rel of pkgMap.values()) {
          this.stmts.insertRelease.run(rel.package, rel.version, rel.day);
        }
      }
      for (const adv of nextState.advisories.values()) {
        this.stmts.insertAdvisory.run(
          adv.advisory_id,
          adv.package,
          JSON.stringify(adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed }))),
          adv.severity,
          adv.likelihood,
          adv.published_day,
          adv.exploited_day
        );
      }
      for (const exp of nextState.exposures.values()) {
        this.stmts.upsertExposure.run(
          exp.deployment_id,
          exp.advisory_id,
          exp.opened_day,
          exp.fix_by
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
