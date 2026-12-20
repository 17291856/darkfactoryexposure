import {
  cmpStr,
  compareParsedVersions,
  parseEcosystemVersion,
  slaDaysForSeverity,
  versionInRange,
  versionInRanges,
} from './validation.js';
import {
  checkDeploymentUpgradesRule3,
  lookupReleaseForRunning,
  pkgKey,
} from './graph.js';

const MAX_UNFROZEN_GAP = 60;
const PHASE1_NODE_BUDGET = 4000;
const PHASE2_NODE_BUDGET = 25000;

export function isFrozenInList(depFreezes, d) {
  if (!depFreezes || depFreezes.length === 0) return false;
  for (let i = 0; i < depFreezes.length; i++) {
    const f = depFreezes[i];
    if (f.from <= d && d <= f.until) return true;
  }
  return false;
}

export function isDeploymentFrozen(state, depId, d) {
  return isFrozenInList(state.freezesByDep.get(depId), d);
}

/**
 * Computes the number of days (1..MAX_UNFROZEN_GAP) until the next unfrozen maintenance
 * window strictly after `day`.
 */
export function nextUnfrozenWindowGap(day, windows, depFreezes, maxHorizon = MAX_UNFROZEN_GAP) {
  for (let g = 1; g <= maxHorizon; g++) {
    const nextDay = day + g;
    if (windows.includes(nextDay % 7) && !isFrozenInList(depFreezes, nextDay)) {
      return g;
    }
  }
  return maxHorizon;
}

export function makeSlotKey(ecosystem, pkg, orderKey) {
  return `${ecosystem}\0${pkg}\0${orderKey}`;
}

/**
 * Counts Stage 2/3 upgrade slots consumed by a list of upgrades:
 * - Each `plain` upgrade consumes 1 slot.
 * - Non-plain (`wren`, `heron`, `crane`) upgrades of the same `(ecosystem, package)`
 *   to the same version (by version order) share 1 slot.
 */
export function countPlanSlots(upgrades) {
  let slots = 0;
  const sharedKeys = new Set();
  for (let i = 0; i < upgrades.length; i++) {
    const u = upgrades[i];
    if (u.ecosystem === 'plain') {
      slots++;
    } else {
      const parsed = u.parsed || parseEcosystemVersion(u.ecosystem, u.version);
      const key = makeSlotKey(u.ecosystem, u.package, parsed.orderKey);
      if (!sharedKeys.has(key)) {
        sharedKeys.add(key);
        slots++;
      }
    }
  }
  return slots;
}

function exploitFactorMilli(adv) {
  if (adv.exploited_day !== null) return 10000n;
  return 1000n + 2n * BigInt(adv.likelihood);
}

function overdueSumOverHorizon(day, horizonDays, fixBy) {
  const endDay = day + horizonDays - 1;
  if (endDay <= fixBy) {
    return BigInt(horizonDays);
  }
  if (day > fixBy) {
    return 5n * BigInt(horizonDays);
  }
  const normalDays = fixBy - day + 1;
  const overdueDays = horizonDays - normalDays;
  return BigInt(normalDays) + 5n * BigInt(overdueDays);
}

function immediateWeight(criticality, adv, day, fixBy) {
  const exploit = adv.exploited_day !== null && adv.exploited_day <= day ? 10n : 1n;
  const overdue = day > fixBy ? 5n : 1n;
  return BigInt(criticality) * BigInt(adv.severity) * exploit * overdue;
}

function expectedHorizonRisk(criticality, adv, day, horizonDays, fixBy) {
  const crit = BigInt(criticality);
  const sev = BigInt(adv.severity);
  const expFactor = exploitFactorMilli(adv);
  const ovSum = overdueSumOverHorizon(day, horizonDays, fixBy);
  return crit * sev * expFactor * ovSum;
}

function canonicalReqSig(requires) {
  if (!requires || requires.length === 0) return '';
  const parts = [];
  for (let i = 0; i < requires.length; i++) {
    const r = requires[i];
    const lo = r.range.introducedParsed ? r.range.introducedParsed.orderKey : '';
    const hi = r.range.fixedParsed ? r.range.fixedParsed.orderKey : '';
    parts.push(`${r.package}\x01${lo}\x01${hi}`);
  }
  parts.sort(cmpStr);
  return parts.join('\x02');
}

/**
 * Evaluates exact BigInt risk impact of upgrading a single `(pKey -> relMeta)` on `depCtx`.
 */
function evalSinglePkgImpact(depCtx, pKey, relMeta, day) {
  const dep = depCtx.dep;
  const { gap, penaltyHorizon } = depCtx.gapInfo;
  const openItems = depCtx.openByPkg.get(pKey);
  const openAdvIds = depCtx.openAdvIdsByPkg.get(pKey);
  const advList = depCtx.advListByPkg.get(pKey) || [];

  let closedCount = 0;
  let savedHorizon = 0n;
  let immediateSaving = 0n;

  if (openItems) {
    for (let i = 0; i < openItems.length; i++) {
      const { exp, adv } = openItems[i];
      if (!relMeta.matchingAdvIds.has(adv.advisory_id)) {
        closedCount++;
        savedHorizon += expectedHorizonRisk(dep.criticality, adv, day, gap, exp.fix_by);
        immediateSaving += immediateWeight(dep.criticality, adv, day, exp.fix_by);
      }
    }
  }

  let newlyOpenedCount = 0;
  let openedPenalty = 0n;
  let immediateOpened = 0n;

  if (relMeta.matchingAdvIds.size > 0 && advList.length > 0) {
    for (let i = 0; i < advList.length; i++) {
      const adv = advList[i];
      if (openAdvIds && openAdvIds.has(adv.advisory_id)) continue;
      if (relMeta.matchingAdvIds.has(adv.advisory_id)) {
        newlyOpenedCount++;
        const newFixBy = day + slaDaysForSeverity(adv.severity);
        openedPenalty += expectedHorizonRisk(dep.criticality, adv, day, penaltyHorizon, newFixBy);
        immediateOpened += immediateWeight(dep.criticality, adv, day, newFixBy);
      }
    }
  }

  return {
    closedCount,
    newlyOpenedCount,
    netSaving: savedHorizon - openedPenalty,
    netImmediate: immediateSaving - immediateOpened,
  };
}

/**
 * Exact BigInt comparator for Phase 1 actions (best first: negative means `a` is better than `b`).
 */
function comparePhase1ActionsDesc(a, b) {
  // Free positive-saving actions (cost === 0, netSaving > 0) beat any positive-cost action.
  const aFreePos = a.cost === 0 && a.netSaving > 0n;
  const bFreePos = b.cost === 0 && b.netSaving > 0n;
  if (aFreePos !== bFreePos) return aFreePos ? -1 : 1;
  if (aFreePos && bFreePos) {
    if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
    if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
    if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
    if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
    return cmpStr(a.sortKey, b.sortKey);
  }

  const aNonNeg = a.netSaving >= 0n;
  const bNonNeg = b.netSaving >= 0n;
  if (aNonNeg !== bNonNeg) return aNonNeg ? -1 : 1;

  if (aNonNeg) {
    // Both cost >= 1 and netSaving >= 0n: compare netSaving / cost exactly via cross-multiplication.
    const lhs = a.netSaving * BigInt(b.cost);
    const rhs = b.netSaving * BigInt(a.cost);
    if (lhs !== rhs) return lhs > rhs ? -1 : 1;
    if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
    const immL = a.netImmediate * BigInt(b.cost);
    const immR = b.netImmediate * BigInt(a.cost);
    if (immL !== immR) return immL > immR ? -1 : 1;
  } else {
    // Both negative: smaller loss wins.
    if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
    if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
  }

  if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
  if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
  if (a.cost !== b.cost) return a.cost - b.cost;
  return cmpStr(a.sortKey, b.sortKey);
}

/**
 * Exact BigInt comparator for Phase 2 (Rule 4 saturation) actions.
 * Prefers highest netSaving (least bad), then highest netImmediate, fewest extra slots,
 * most closed exposures, deterministic sortKey.
 */
function comparePhase2ActionsDesc(a, b) {
  if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
  if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
  if (a.cost !== b.cost) return a.cost - b.cost;
  if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
  if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
  return cmpStr(a.sortKey, b.sortKey);
}

function slotCostForRelease(relMeta, usedSharedSlots) {
  if (relMeta.ecosystem === 'plain') return 1;
  return usedSharedSlots.has(relMeta.slotKey) ? 0 : 1;
}

/**
 * Builds per-deployment context for fast Rule 3 constraint propagation and solver execution.
 */
function buildDepContext(state, dep, gapInfo, openByPkg, pkgReleasesMeta, day) {
  const runningRelByPkg = new Map();
  const incomingRunningByTarget = new Map(); // targetKey -> Array<{ rKey, req }>
  const openAdvIdsByPkg = new Map();
  const advListByPkg = new Map();

  for (const [pKey, openItems] of openByPkg.entries()) {
    const s = new Set();
    for (let i = 0; i < openItems.length; i++) {
      s.add(openItems[i].adv.advisory_id);
    }
    openAdvIdsByPkg.set(pKey, s);
  }

  for (const [pKey, info] of dep.packages.entries()) {
    const rel = lookupReleaseForRunning(state.releasesByPkg, info);
    runningRelByPkg.set(pKey, rel);
    advListByPkg.set(pKey, state.advisoriesByPkg.get(pKey) || []);
    if (rel && rel.requires && rel.requires.length > 0) {
      for (let i = 0; i < rel.requires.length; i++) {
        const req = rel.requires[i];
        const targetKey = pkgKey(info.ecosystem, req.package);
        if (!dep.packages.has(targetKey)) continue;
        let list = incomingRunningByTarget.get(targetKey);
        if (!list) {
          list = [];
          incomingRunningByTarget.set(targetKey, list);
        }
        list.push({ rKey: pKey, req });
      }
    }
  }

  // Collect all candidate non-yanked newer releases per running package on `dep`
  // whose outgoing requires ALL refer to packages `dep` actually runs (otherwise impossible under Rule 3).
  const allValidRelsByPkg = new Map(); // pKey -> relMeta[] (descending version order)
  const incomingRangesByTarget = new Map(); // targetKey -> range[]

  function addIncomingRange(targetKey, range) {
    let list = incomingRangesByTarget.get(targetKey);
    if (!list) {
      list = [];
      incomingRangesByTarget.set(targetKey, list);
    }
    list.push(range);
  }

  // Record incoming ranges from currently running releases.
  for (const [targetKey, list] of incomingRunningByTarget.entries()) {
    for (let i = 0; i < list.length; i++) {
      addIncomingRange(targetKey, list[i].req.range);
    }
  }

  // Collect feasible newer releases per package on `dep` and their outgoing ranges.
  for (const [pKey, info] of dep.packages.entries()) {
    const allRels = pkgReleasesMeta.get(pKey);
    if (!allRels || allRels.length === 0) continue;
    const feasible = [];
    for (let i = 0; i < allRels.length; i++) {
      const r = allRels[i];
      if (compareParsedVersions(r.parsed, info.parsed) <= 0) {
        // allRels is sorted descending, so all remaining are <= running version
        break;
      }
      // Prune releases requiring a package not run by `dep` (can never satisfy Rule 3).
      let runsAllTargets = true;
      const reqs = r.requires;
      if (reqs && reqs.length > 0) {
        for (let j = 0; j < reqs.length; j++) {
          if (!dep.packages.has(pkgKey(r.ecosystem, reqs[j].package))) {
            runsAllTargets = false;
            break;
          }
        }
      }
      if (!runsAllTargets) continue;
      feasible.push(r);
      if (reqs && reqs.length > 0) {
        for (let j = 0; j < reqs.length; j++) {
          addIncomingRange(pkgKey(r.ecosystem, reqs[j].package), reqs[j].range);
        }
      }
    }
    if (feasible.length > 0) {
      allValidRelsByPkg.set(pKey, feasible);
    }
  }

  // Precompute per-(pKey, rel) impact and incoming-range signature on `dep`.
  const impactCache = new Map(); // `${pKey}\0${orderKey}` -> impact
  const depSigCache = new Map(); // `${pKey}\0${orderKey}` -> base dep-equivalence sig

  const depCtx = {
    depId: dep.deployment_id,
    dep,
    gapInfo,
    openByPkg,
    openAdvIdsByPkg,
    advListByPkg,
    runningRelByPkg,
    incomingRunningByTarget,
    allValidRelsByPkg,
    incomingRangesByTarget,
    impactCache,
    depSigCache,
    getImpact(pKey, relMeta) {
      const k = `${pKey}\0${relMeta.orderKey}`;
      let imp = impactCache.get(k);
      if (!imp) {
        imp = evalSinglePkgImpact(depCtx, pKey, relMeta, day);
        impactCache.set(k, imp);
      }
      return imp;
    },
    getDedupRels(pKey, usedSharedSlots) {
      const feasible = allValidRelsByPkg.get(pKey);
      if (!feasible || feasible.length === 0) return [];
      const inRanges = incomingRangesByTarget.get(pKey) || [];
      const out = [];
      const seen = new Set();
      for (let i = 0; i < feasible.length; i++) {
        const r = feasible[i];
        const cacheKey = `${pKey}\0${r.orderKey}`;
        let baseSig = depSigCache.get(cacheKey);
        if (baseSig === undefined) {
          let bits = '';
          for (let j = 0; j < inRanges.length; j++) {
            bits += versionInRange(r.parsed, inRanges[j]) ? '1' : '0';
          }
          baseSig = `${r.advSig}|${r.reqSig}|${bits}`;
          depSigCache.set(cacheKey, baseSig);
        }
        // Keep any already-shared release distinct so 0-extra-slot options are never pruned.
        const fullSig =
          r.ecosystem !== 'plain' && usedSharedSlots.has(r.slotKey)
            ? `S:${r.slotKey}`
            : baseSig;
        if (seen.has(fullSig)) continue;
        seen.add(fullSig);
        out.push(r);
      }
      return out;
    },
  };

  return depCtx;
}

/**
 * Exact MRV backtracking solver on a single deployment `depCtx`:
 * Starting from `existingUpgrades` (Map<pKey, relMeta>) + `(seedKey -> seedRel)`,
 * finds the best Rule-3-valid upgrade set within `maxExtraSlots` additional slots
 * relative to `usedSharedSlots`.
 *
 * Returns `null` if no valid completion exists within `maxExtraSlots`.
 */
function solveSeedOnDeployment(
  depCtx,
  existingUpgrades,
  seedKey,
  seedRel,
  usedSharedSlots,
  maxExtraSlots,
  nodeBudget,
  mode // 'phase1' | 'phase2'
) {
  const dep = depCtx.dep;
  const seedCost = slotCostForRelease(seedRel, usedSharedSlots);
  if (seedCost > maxExtraSlots) return null;

  // Build initial assignment map.
  const assign = new Map(existingUpgrades);
  assign.set(seedKey, seedRel);

  // Quick check: does `seedRel` immediately violate any requirement with already-fixed `existingUpgrades`?
  if (seedRel.requires && seedRel.requires.length > 0) {
    for (let i = 0; i < seedRel.requires.length; i++) {
      const req = seedRel.requires[i];
      const tKey = pkgKey(seedRel.ecosystem, req.package);
      if (!dep.packages.has(tKey)) return null;
      const fixedTarget = existingUpgrades.get(tKey);
      if (fixedTarget && !versionInRange(fixedTarget.parsed, req.range)) {
        return null;
      }
    }
  }
  for (const [eKey, eRel] of existingUpgrades.entries()) {
    if (!eRel.requires || eRel.requires.length === 0) continue;
    for (let i = 0; i < eRel.requires.length; i++) {
      const req = eRel.requires[i];
      const tKey = pkgKey(eRel.ecosystem, req.package);
      if (tKey === seedKey && !versionInRange(seedRel.parsed, req.range)) {
        return null;
      }
    }
  }

  let bestSolution = null;
  let nodesVisited = 0;

  // Cache deduped candidate domains per package for this solver call.
  const domainCache = new Map();
  function getBaseDomain(pKey) {
    let d = domainCache.get(pKey);
    if (d === undefined) {
      d = depCtx.getDedupRels(pKey, usedSharedSlots);
      domainCache.set(pKey, d);
    }
    return d;
  }

  // Helper: evaluate a complete valid `assign` (only newly added upgrades vs `existingUpgrades`).
  function evaluateValidAssign(curAssign, curExtraSlots) {
    let netSaving = 0n;
    let netImmediate = 0n;
    let closedCount = 0;
    let newlyOpenedCount = 0;
    const newUpgrades = [];
    let hasPlain = false;

    for (const [k, r] of curAssign.entries()) {
      if (existingUpgrades.has(k)) continue;
      const imp = depCtx.getImpact(k, r);
      netSaving += imp.netSaving;
      netImmediate += imp.netImmediate;
      closedCount += imp.closedCount;
      newlyOpenedCount += imp.newlyOpenedCount;
      if (r.ecosystem === 'plain') hasPlain = true;
      newUpgrades.push({
        pKey: k,
        ecosystem: r.ecosystem,
        package: r.package,
        rel: r,
        slotKey: r.slotKey,
      });
    }

    if (closedCount === 0) return;

    newUpgrades.sort((a, b) => cmpStr(a.pKey, b.pKey));
    const sigParts = [];
    for (let i = 0; i < newUpgrades.length; i++) {
      sigParts.push(newUpgrades[i].slotKey);
    }
    const nonPlainSig = hasPlain ? null : sigParts.join('|');
    const sortKey = `${depCtx.depId}\0${sigParts.join('|')}`;

    const sol = {
      depId: depCtx.depId,
      newUpgrades,
      nonPlainSig,
      hasPlain,
      cost: curExtraSlots,
      netSaving,
      netImmediate,
      closedCount,
      newlyOpenedCount,
      sortKey,
    };

    if (bestSolution === null) {
      bestSolution = sol;
      return;
    }

    const cmp =
      mode === 'phase1'
        ? comparePhase1ActionsDesc(sol, bestSolution)
        : comparePhase2ActionsDesc(sol, bestSolution);
    if (cmp < 0) {
      bestSolution = sol;
    }
  }

  function backtrack(curExtraSlots) {
    nodesVisited++;
    if (nodesVisited > nodeBudget) return;

    // Collect all unassigned packages that MUST be upgraded due to violated Rule 3 constraints.
    // Maps forcedPkgKey -> { requiredRanges: range[], mustSatisfyTargets: Array<{ targetKey, targetParsed }> }
    const forced = new Map();

    // 1. Outgoing requirements of every package currently in `assign`.
    for (const [, uRel] of assign.entries()) {
      const reqs = uRel.requires;
      if (!reqs || reqs.length === 0) continue;
      for (let i = 0; i < reqs.length; i++) {
        const req = reqs[i];
        const vKey = pkgKey(uRel.ecosystem, req.package);
        if (!dep.packages.has(vKey)) return; // impossible
        const assignedV = assign.get(vKey);
        if (assignedV) {
          if (!versionInRange(assignedV.parsed, req.range)) return; // conflict
        } else {
          const runningV = dep.packages.get(vKey);
          if (!versionInRange(runningV.parsed, req.range)) {
            let entry = forced.get(vKey);
            if (!entry) {
              entry = { requiredRanges: [] };
              forced.set(vKey, entry);
            }
            entry.requiredRanges.push(req.range);
          }
        }
      }
    }

    // 2. Incoming requirements ON every package currently in `assign` from unassigned running packages.
    for (const [uKey, uRel] of assign.entries()) {
      const incoming = depCtx.incomingRunningByTarget.get(uKey);
      if (!incoming) continue;
      for (let i = 0; i < incoming.length; i++) {
        const { rKey, req } = incoming[i];
        if (assign.has(rKey)) continue;
        if (!versionInRange(uRel.parsed, req.range)) {
          if (!forced.has(rKey)) {
            forced.set(rKey, { requiredRanges: [] });
          }
        }
      }
    }

    // If no unassigned package is forced, `assign` satisfies ALL of Rule 3!
    if (forced.size === 0) {
      evaluateValidAssign(assign, curExtraSlots);
      return;
    }

    // Also collect ALL outgoing requirements from `assign` targeting each forced package
    // (including ones that happened to be satisfied by its running version — the new version MUST still satisfy them!).
    for (const [, uRel] of assign.entries()) {
      const reqs = uRel.requires;
      if (!reqs || reqs.length === 0) continue;
      for (let i = 0; i < reqs.length; i++) {
        const req = reqs[i];
        const vKey = pkgKey(uRel.ecosystem, req.package);
        const entry = forced.get(vKey);
        if (entry) {
          entry.requiredRanges.push(req.range);
        }
      }
    }

    // Compute filtered candidate domains for each forced package, compute lower bound on remaining extra slots,
    // and select MRV (Minimum Remaining Values) variable.
    let bestVarKey = null;
    let bestVarDomain = null;
    let minRemainingExtraSlots = 0;

    for (const [fKey, entry] of forced.entries()) {
      const baseDom = getBaseDomain(fKey);
      const filtered = [];
      let minCostForVar = 2;

      for (let i = 0; i < baseDom.length; i++) {
        const cand = baseDom[i];
        const cCost = slotCostForRelease(cand, usedSharedSlots);
        if (curExtraSlots + cCost > maxExtraSlots) continue;

        // Check all required ranges on `fKey` from currently assigned packages.
        let ok = true;
        for (let j = 0; j < entry.requiredRanges.length; j++) {
          if (!versionInRange(cand.parsed, entry.requiredRanges[j])) {
            ok = false;
            break;
          }
        }
        if (!ok) continue;

        // Check `cand`'s own outgoing requirements against all currently assigned packages.
        const cReqs = cand.requires;
        if (cReqs && cReqs.length > 0) {
          for (let j = 0; j < cReqs.length; j++) {
            const cReq = cReqs[j];
            const tKey = pkgKey(cand.ecosystem, cReq.package);
            const assignedT = assign.get(tKey);
            if (assignedT && !versionInRange(assignedT.parsed, cReq.range)) {
              ok = false;
              break;
            }
          }
        }
        if (!ok) continue;

        filtered.push(cand);
        if (cCost < minCostForVar) minCostForVar = cCost;
      }

      if (filtered.length === 0) {
        return; // Fail-fast: forced package has 0 valid releases!
      }

      minRemainingExtraSlots += minCostForVar;
      if (curExtraSlots + minRemainingExtraSlots > maxExtraSlots) {
        return; // Slot budget lower bound prune!
      }

      if (bestVarDomain === null || filtered.length < bestVarDomain.length) {
        bestVarKey = fKey;
        bestVarDomain = filtered;
      }
    }

    // Order `bestVarDomain` to explore cheapest & highest-impact candidates first.
    if (bestVarDomain.length > 1) {
      bestVarDomain.sort((a, b) => {
        const ca = slotCostForRelease(a, usedSharedSlots);
        const cb = slotCostForRelease(b, usedSharedSlots);
        if (ca !== cb) return ca - cb;
        const ia = depCtx.getImpact(bestVarKey, a);
        const ib = depCtx.getImpact(bestVarKey, b);
        if (ia.netSaving !== ib.netSaving) return ia.netSaving > ib.netSaving ? -1 : 1;
        return compareParsedVersions(b.parsed, a.parsed);
      });
    }

    for (let i = 0; i < bestVarDomain.length; i++) {
      const cand = bestVarDomain[i];
      const cCost = slotCostForRelease(cand, usedSharedSlots);
      assign.set(bestVarKey, cand);
      backtrack(curExtraSlots + cCost);
      assign.delete(bestVarKey);
      if (nodesVisited > nodeBudget) return;
      // In Phase 2 saturation, if we found a non-negative or 0-extra-slot solution quickly, we can keep searching briefly or break if nodesVisited > 2000.
      if (mode === 'phase2' && bestSolution !== null && nodesVisited > 2000) return;
    }
  }

  backtrack(seedCost);
  return bestSolution;
}

/**
 * Checks if adding a single upgrade `(pKey -> relMeta)` on top of `existingUpgrades`
 * satisfies Rule 3 without any companion upgrades.
 */
function isSingleUpgradeRule3Valid(depCtx, existingUpgrades, pKey, relMeta) {
  const dep = depCtx.dep;
  // 1. Check outgoing requirements of `relMeta`.
  const reqs = relMeta.requires;
  if (reqs && reqs.length > 0) {
    for (let i = 0; i < reqs.length; i++) {
      const req = reqs[i];
      const tKey = pkgKey(relMeta.ecosystem, req.package);
      const tUp = existingUpgrades.get(tKey);
      const tParsed = tUp ? tUp.parsed : dep.packages.get(tKey)?.parsed;
      if (!tParsed || !versionInRange(tParsed, req.range)) {
        return false;
      }
    }
  }

  // 2. Check incoming requirements on `pKey` from existing upgrades on `dep`.
  for (const [, eRel] of existingUpgrades.entries()) {
    if (!eRel.requires || eRel.requires.length === 0) continue;
    for (let i = 0; i < eRel.requires.length; i++) {
      const req = eRel.requires[i];
      if (pkgKey(eRel.ecosystem, req.package) === pKey) {
        if (!versionInRange(relMeta.parsed, req.range)) {
          return false;
        }
      }
    }
  }

  // 3. Check incoming requirements on `pKey` from unassigned running packages on `dep`.
  const incoming = depCtx.incomingRunningByTarget.get(pKey);
  if (incoming) {
    for (let i = 0; i < incoming.length; i++) {
      const { rKey, req } = incoming[i];
      if (existingUpgrades.has(rKey)) continue;
      if (!versionInRange(relMeta.parsed, req.range)) {
        return false;
      }
    }
  }

  return true;
}

/**
 * Computes candidate single-package and multi-package Rule-3-valid upgrades for one deployment.
 */
function computeDepCandidates(depCtx, existingUpgrades, usedSharedSlots, remainingSlots) {
  const singlePlain = [];
  const singleNonPlain = [];
  const multiSets = [];

  for (const [pKey] of depCtx.openByPkg.entries()) {
    if (existingUpgrades.has(pKey)) continue;
    const feasible = depCtx.allValidRelsByPkg.get(pKey);
    if (!feasible || feasible.length === 0) continue;

    // 1. Evaluate all single-package Rule-3-valid closing upgrades.
    // For plain, keep only the single best release per (dep, pkg).
    // For non-plain, keep all unique-advisory/shared releases that are single-package valid so shared-slot bundles can match across deployments!
    let bestPlainSingle = null;
    const seenNonPlainSingle = new Set();

    for (let i = 0; i < feasible.length; i++) {
      const rel = feasible[i];
      const imp = depCtx.getImpact(pKey, rel);
      if (imp.closedCount === 0) continue;

      if (isSingleUpgradeRule3Valid(depCtx, existingUpgrades, pKey, rel)) {
        const cost = slotCostForRelease(rel, usedSharedSlots);
        if (cost > remainingSlots) continue;

        if (rel.ecosystem === 'plain') {
          const cand = {
            kind: 'single-plain',
            depId: depCtx.depId,
            pKey,
            ecosystem: 'plain',
            package: rel.package,
            rel,
            cost: 1,
            netSaving: imp.netSaving,
            netImmediate: imp.netImmediate,
            closedCount: imp.closedCount,
            newlyOpenedCount: imp.newlyOpenedCount,
            sortKey: `plain\0${rel.package}\0${depCtx.depId}\0${rel.version}`,
          };
          if (bestPlainSingle === null || comparePhase1ActionsDesc(cand, bestPlainSingle) < 0) {
            bestPlainSingle = cand;
          }
        } else {
          // Keep every distinct slotKey that improves over seen or is unique (we dedup per advSig+shared only if single-valid?
          // No: different deployments might only allow different versions in [1.1, 2.0), so keep all single-valid non-plain releases
          // that aren't identical orderKey!)
          if (!seenNonPlainSingle.has(rel.slotKey)) {
            seenNonPlainSingle.add(rel.slotKey);
            singleNonPlain.push({
              depId: depCtx.depId,
              pKey,
              ecosystem: rel.ecosystem,
              package: rel.package,
              rel,
              slotKey: rel.slotKey,
              cost,
              netSaving: imp.netSaving,
              netImmediate: imp.netImmediate,
              closedCount: imp.closedCount,
              newlyOpenedCount: imp.newlyOpenedCount,
            });
          }
        }
      }
    }

    if (bestPlainSingle !== null && bestPlainSingle.netSaving >= 0n) {
      singlePlain.push(bestPlainSingle);
    }

    // 2. Multi-package coordinated upgrades via exact MRV solver.
    // Run on deduped candidate releases for `pKey` that close at least 1 exposure and are NOT single-package valid.
    const dedupRels = depCtx.getDedupRels(pKey, usedSharedSlots);
    const seenMultiSig = new Set();
    for (let i = 0; i < dedupRels.length; i++) {
      const rel = dedupRels[i];
      const imp = depCtx.getImpact(pKey, rel);
      if (imp.closedCount === 0) continue;
      if (isSingleUpgradeRule3Valid(depCtx, existingUpgrades, pKey, rel)) continue;

      const sol = solveSeedOnDeployment(
        depCtx,
        existingUpgrades,
        pKey,
        rel,
        usedSharedSlots,
        remainingSlots,
        PHASE1_NODE_BUDGET,
        'phase1'
      );
      if (sol && sol.newUpgrades.length >= 2) {
        if (!seenMultiSig.has(sol.sortKey)) {
          seenMultiSig.add(sol.sortKey);
          multiSets.push(sol);
        }
      }
    }
  }

  let maxMultiCost = 0;
  for (let i = 0; i < multiSets.length; i++) {
    if (multiSets[i].cost > maxMultiCost) maxMultiCost = multiSets[i].cost;
  }

  return {
    singlePlain,
    singleNonPlain,
    multiSets,
    maxMultiCost,
  };
}

/**
 * Stage 3 Quarter-Loss optimized daily upgrade planner with exact multi-package
 * dependency solver strictly obeying Stage 3 Rule 3 & replaced Rule 4.
 */
export function computeOptimizedPlan(state, day, slots) {
  if (slots === 0) {
    return [];
  }

  const dayOfWeek = day % 7;

  // 1. Identify eligible deployments (in-window, not frozen) that have open exposures.
  const depGapCache = new Map();
  const openByDepPkg = new Map(); // depId -> Map<pKey, Array<{ exp, adv }>>
  const activePkgs = new Set();

  for (const exp of state.exposures.values()) {
    const dep = state.deployments.get(exp.deployment_id);
    if (!dep || !dep.windows.includes(dayOfWeek)) continue;

    let gapInfo = depGapCache.get(dep.deployment_id);
    if (gapInfo === undefined) {
      const depFreezes = state.freezesByDep.get(dep.deployment_id);
      if (isFrozenInList(depFreezes, day)) {
        depGapCache.set(dep.deployment_id, null);
        continue;
      }
      const gap = nextUnfrozenWindowGap(day, dep.windows, depFreezes);
      gapInfo = { gap, penaltyHorizon: gap < 7 ? 7 : gap };
      depGapCache.set(dep.deployment_id, gapInfo);
    } else if (gapInfo === null) {
      continue;
    }

    const adv = state.advisories.get(exp.advisory_id);
    if (!adv) continue;

    const pKey = pkgKey(adv.ecosystem, adv.package);
    let byPkg = openByDepPkg.get(dep.deployment_id);
    if (!byPkg) {
      byPkg = new Map();
      openByDepPkg.set(dep.deployment_id, byPkg);
    }
    let list = byPkg.get(pKey);
    if (!list) {
      list = [];
      byPkg.set(pKey, list);
    }
    list.push({ exp, adv });
  }

  if (openByDepPkg.size === 0) {
    return [];
  }

  // Collect every package run by ANY eligible deployment (since companion upgrades can touch
  // packages that don't themselves have open exposures!).
  for (const depId of openByDepPkg.keys()) {
    const dep = state.deployments.get(depId);
    for (const pKey of dep.packages.keys()) {
      activePkgs.add(pKey);
    }
  }

  // 2. Precompute non-yanked release metadata (advisory signatures + requires signatures) once per active package.
  const pkgReleasesMeta = new Map(); // pKey -> relMeta[] sorted descending by version
  for (const pKey of activePkgs) {
    const relMap = state.releasesByPkg.get(pKey);
    if (!relMap || relMap.size === 0) continue;
    const advList = state.advisoriesByPkg.get(pKey) || [];
    const list = [];
    for (const rel of relMap.values()) {
      if (rel.yanked) continue;
      const matchingAdvIds = new Set();
      let advSig = '';
      for (let i = 0; i < advList.length; i++) {
        const adv = advList[i];
        if (versionInRanges(rel.parsed, adv.ranges)) {
          matchingAdvIds.add(adv.advisory_id);
          advSig += i + ',';
        }
      }
      list.push({
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
        parsed: rel.parsed,
        orderKey: rel.orderKey,
        slotKey: makeSlotKey(rel.ecosystem, rel.package, rel.orderKey),
        requires: rel.requires || [],
        matchingAdvIds,
        advSig,
        reqSig: canonicalReqSig(rel.requires),
      });
    }
    if (list.length > 0) {
      list.sort((a, b) => compareParsedVersions(b.parsed, a.parsed));
      pkgReleasesMeta.set(pKey, list);
    }
  }

  // 3. Build per-deployment contexts and reverse index (pKey -> Set<depId>) for fast dirty marking.
  const depContexts = new Map();
  const depsByPkg = new Map();
  const existingUpgradesByDep = new Map();

  for (const [depId, openByPkg] of openByDepPkg.entries()) {
    const dep = state.deployments.get(depId);
    const gapInfo = depGapCache.get(depId);
    const ctx = buildDepContext(state, dep, gapInfo, openByPkg, pkgReleasesMeta, day);
    depContexts.set(depId, ctx);
    existingUpgradesByDep.set(depId, new Map());
    for (const pKey of dep.packages.keys()) {
      let set = depsByPkg.get(pKey);
      if (!set) {
        set = new Set();
        depsByPkg.set(pKey, set);
      }
      set.add(depId);
    }
  }

  const usedSharedSlots = new Set();
  const selectedUpgrades = [];
  let slotsUsed = 0;

  function applyUpgrades(upgradeItems) {
    const touchedDeps = new Set();
    const newSharedPkgs = new Set();

    for (let i = 0; i < upgradeItems.length; i++) {
      const { depId, pKey, rel } = upgradeItems[i];
      const existing = existingUpgradesByDep.get(depId);
      if (existing.has(pKey)) continue;
      existing.set(pKey, rel);
      selectedUpgrades.push({
        deployment_id: depId,
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
        parsed: rel.parsed,
      });
      touchedDeps.add(depId);

      if (rel.ecosystem === 'plain') {
        slotsUsed++;
      } else if (!usedSharedSlots.has(rel.slotKey)) {
        usedSharedSlots.add(rel.slotKey);
        slotsUsed++;
        newSharedPkgs.add(pKey);
      }
    }

    return { touchedDeps, newSharedPkgs };
  }

  // 4. Phase 1: Quarter-Loss Optimization (including 0-extra-slot positive piggybacking).
  const depCandCache = new Map();
  const dirtyDeps = new Set(depContexts.keys());

  while (true) {
    const remainingSlots = slots - slotsUsed;

    // Recompute dirty deployments (or ones with multi-package candidates exceeding remainingSlots).
    for (const [depId, ctx] of depContexts.entries()) {
      const cached = depCandCache.get(depId);
      if (dirtyDeps.has(depId) || !cached || cached.maxMultiCost > remainingSlots) {
        depCandCache.set(
          depId,
          computeDepCandidates(ctx, existingUpgradesByDep.get(depId), usedSharedSlots, remainingSlots)
        );
      }
    }
    dirtyDeps.clear();

    let bestAction = null;

    function considerAction(action) {
      if (bestAction === null || comparePhase1ActionsDesc(action, bestAction) < 0) {
        bestAction = action;
      }
    }

    // Aggregate across all deployments:
    const nonPlainSingleBySlot = new Map(); // slotKey -> entry[]
    const multiSharedBySig = new Map(); // nonPlainSig -> sol[]

    for (const cached of depCandCache.values()) {
      // Plain single-package candidates (need remainingSlots >= 1).
      if (remainingSlots >= 1) {
        for (let i = 0; i < cached.singlePlain.length; i++) {
          const act = cached.singlePlain[i];
          if (act.netSaving >= 0n) {
            considerAction({
              cost: 1,
              netSaving: act.netSaving,
              netImmediate: act.netImmediate,
              closedCount: act.closedCount,
              newlyOpenedCount: act.newlyOpenedCount,
              sortKey: act.sortKey,
              items: [{ depId: act.depId, pKey: act.pKey, rel: act.rel }],
            });
          }
        }
      }

      // Non-plain single-package candidates (group by slotKey).
      for (let i = 0; i < cached.singleNonPlain.length; i++) {
        const entry = cached.singleNonPlain[i];
        let list = nonPlainSingleBySlot.get(entry.slotKey);
        if (!list) {
          list = [];
          nonPlainSingleBySlot.set(entry.slotKey, list);
        }
        list.push(entry);
      }

      // Multi-package candidates.
      for (let i = 0; i < cached.multiSets.length; i++) {
        const sol = cached.multiSets[i];
        if (sol.cost > remainingSlots) continue;
        if (sol.nonPlainSig !== null) {
          let list = multiSharedBySig.get(sol.nonPlainSig);
          if (!list) {
            list = [];
            multiSharedBySig.set(sol.nonPlainSig, list);
          }
          list.push(sol);
        } else {
          // Contains at least one plain upgrade -> single-deployment action.
          const allowed = sol.cost === 0 ? sol.netSaving > 0n : sol.netSaving >= 0n;
          if (allowed) {
            considerAction({
              cost: sol.cost,
              netSaving: sol.netSaving,
              netImmediate: sol.netImmediate,
              closedCount: sol.closedCount,
              newlyOpenedCount: sol.newlyOpenedCount,
              sortKey: sol.sortKey,
              items: sol.newUpgrades.map((u) => ({ depId: sol.depId, pKey: u.pKey, rel: u.rel })),
            });
          }
        }
      }
    }

    // Score non-plain single-package shared-slot bundles.
    for (const [slotKey, entries] of nonPlainSingleBySlot.entries()) {
      const bundleCost = usedSharedSlots.has(slotKey) ? 0 : 1;
      if (bundleCost > remainingSlots) continue;

      let netSaving = 0n;
      let netImmediate = 0n;
      let closedCount = 0;
      let newlyOpenedCount = 0;
      const items = [];
      const depIds = [];

      for (let i = 0; i < entries.length; i++) {
        const e = entries[i];
        if (bundleCost === 0 ? e.netSaving > 0n : e.netSaving >= 0n) {
          netSaving += e.netSaving;
          netImmediate += e.netImmediate;
          closedCount += e.closedCount;
          newlyOpenedCount += e.newlyOpenedCount;
          items.push({ depId: e.depId, pKey: e.pKey, rel: e.rel });
          depIds.push(e.depId);
        }
      }
      if (items.length === 0) continue;
      if (bundleCost === 0 && netSaving <= 0n) continue;
      depIds.sort(cmpStr);
      considerAction({
        cost: bundleCost,
        netSaving,
        netImmediate,
        closedCount,
        newlyOpenedCount,
        sortKey: `shared\0${slotKey}\0${depIds[0]}`,
        items,
      });
    }

    // Score multi-package non-plain shared-slot bundles across deployments with identical upgrade set.
    for (const [sig, sols] of multiSharedBySig.entries()) {
      const bundleCost = sols[0].cost;
      if (bundleCost > remainingSlots) continue;

      let netSaving = 0n;
      let netImmediate = 0n;
      let closedCount = 0;
      let newlyOpenedCount = 0;
      const items = [];
      const depIds = [];

      for (let i = 0; i < sols.length; i++) {
        const s = sols[i];
        if (bundleCost === 0 ? s.netSaving > 0n : s.netSaving >= 0n) {
          netSaving += s.netSaving;
          netImmediate += s.netImmediate;
          closedCount += s.closedCount;
          newlyOpenedCount += s.newlyOpenedCount;
          depIds.push(s.depId);
          for (let j = 0; j < s.newUpgrades.length; j++) {
            const u = s.newUpgrades[j];
            items.push({ depId: s.depId, pKey: u.pKey, rel: u.rel });
          }
        }
      }
      if (items.length === 0) continue;
      if (bundleCost === 0 && netSaving <= 0n) continue;
      depIds.sort(cmpStr);
      considerAction({
        cost: bundleCost,
        netSaving,
        netImmediate,
        closedCount,
        newlyOpenedCount,
        sortKey: `mshared\0${sig}\0${depIds[0]}`,
        items,
      });
    }

    if (bestAction === null) {
      break;
    }

    const { touchedDeps, newSharedPkgs } = applyUpgrades(bestAction.items);
    for (const dId of touchedDeps) dirtyDeps.add(dId);
    for (const pKey of newSharedPkgs) {
      const affected = depsByPkg.get(pKey);
      if (affected) {
        for (const dId of affected) dirtyDeps.add(dId);
      }
    }
  }

  // 5. Phase 2: Strict Rule 4 Saturation Pass.
  // While `slotsUsed < slots`, if ANY Rule-3-allowed set of upgrades on ONE deployment
  // (using 0..remainingSlots additional slots) would close an open exposure, we MUST add it.
  while (slotsUsed < slots) {
    const remainingSlots = slots - slotsUsed;
    let bestSatAction = null;

    for (const [depId, ctx] of depContexts.entries()) {
      const existing = existingUpgradesByDep.get(depId);

      for (const [pKey] of ctx.openByPkg.entries()) {
        if (existing.has(pKey)) continue;
        const dedupRels = ctx.getDedupRels(pKey, usedSharedSlots);
        if (dedupRels.length === 0) continue;

        for (let i = 0; i < dedupRels.length; i++) {
          const rel = dedupRels[i];
          const imp = ctx.getImpact(pKey, rel);
          if (imp.closedCount === 0) continue;

          const sol = solveSeedOnDeployment(
            ctx,
            existing,
            pKey,
            rel,
            usedSharedSlots,
            remainingSlots,
            PHASE2_NODE_BUDGET,
            'phase2'
          );
          if (!sol) continue;

          const candidate = {
            cost: sol.cost,
            netSaving: sol.netSaving,
            netImmediate: sol.netImmediate,
            closedCount: sol.closedCount,
            newlyOpenedCount: sol.newlyOpenedCount,
            sortKey: sol.sortKey,
            items: sol.newUpgrades.map((u) => ({ depId, pKey: u.pKey, rel: u.rel })),
          };

          if (bestSatAction === null || comparePhase2ActionsDesc(candidate, bestSatAction) < 0) {
            bestSatAction = candidate;
          }
        }
      }
    }

    if (bestSatAction === null) {
      break;
    }

    applyUpgrades(bestSatAction.items);
  }

  // Final deterministic output formatting (omit internal `parsed` property).
  selectedUpgrades.sort(
    (a, b) =>
      cmpStr(a.deployment_id, b.deployment_id) ||
      cmpStr(a.ecosystem, b.ecosystem) ||
      cmpStr(a.package, b.package)
  );

  return selectedUpgrades.map((u) => ({
    deployment_id: u.deployment_id,
    ecosystem: u.ecosystem,
    package: u.package,
    version: u.version,
  }));
}

export { checkDeploymentUpgradesRule3 };
